#!/usr/bin/env python3
"""Explicit GitHub-hosted CI-only, bounded fixture for the frozen 0.88 plan.

Not a provisioner. No host nft, route, firewall, conntrack-max/buckets/expect-max
or forwarding writes. All network mutation occurs in new namespaces, with
fd-pinned namespace entry. No local fallback, no customer data or real NIC.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback

HERE = Path(__file__).resolve()
POLICY = HERE.parent.parent / "examples/gateway_ipv4/policy.xgw"
POLICY_SHA = "3e4040069281b8f76848ae07cb2946674932f47c7ae5374c172968509e79b464"
NFT_SHA = "857d9e6b31f39974f2442e23cf7b4fbb9e487d6e102bb6cdbf919cddd9588ee4"
PYTHON = "/usr/bin/python3"
IP = "/usr/sbin/ip"
NSENTER = "/usr/bin/nsenter"
UNSHARE = "/usr/bin/unshare"
GLOBAL_NAMES = ("nf_conntrack_max", "nf_conntrack_buckets", "nf_conntrack_expect_max")
LOOSE = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose"
FORWARDING = ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding")
ALLOWED_SYSCTLS = {
    "/proc/sys/net/ipv4/ip_forward",
    "/proc/sys/net/ipv6/conf/all/forwarding",
    "/proc/sys/net/ipv4/conf/all/rp_filter",
    "/proc/sys/net/ipv4/conf/default/rp_filter",
    "/proc/sys/net/ipv4/conf/lan0/rp_filter",
    "/proc/sys/net/ipv4/conf/wan0/rp_filter",
    LOOSE,
}
# Addresses are documentation/private ranges in a fresh disconnected topology.
LAN_PEER, LAN_GATE = "10.20.0.2", "10.20.0.1"
WAN_GATE, WAN_PEER = "198.51.100.1", "198.51.100.10"
DNS_PEER, DENIED_PEER = "192.0.2.53", "203.0.113.10"
IP6_PEER, IP6_LAN = "fd00:30::2", "fd00:20::2"
SPOOF_LAN, SPOOF_WAN = "10.99.0.2", "10.20.0.99"
# Shared inventories let the offline guard exercise every nonce the actual
# isolated fixture produces, including those derived from IPv6 case labels.
READY_TARGETS = (
    ("tcp-allowed","wan","tcp",WAN_PEER,443),
    ("udp-allowed","wan","udp",DNS_PEER,53),
    ("tcp-port-denied","wan","tcp",WAN_PEER,444),
    ("udp-port-denied","wan","udp",DNS_PEER,54),
    ("peer-denied","wan","tcp",DENIED_PEER,443),
    ("unsolicited-denied","lan","tcp",LAN_PEER,5555),
    ("ipv-six-denied","wan","tcp",IP6_PEER,443),
)
POSITIVE_TARGETS = (("tcp",WAN_PEER,443),("udp",DNS_PEER,53))
DENIED_TARGETS = (
    ("tcp-port","lan","tcp",WAN_PEER,444,LAN_PEER,"lan0","wan0"),
    ("udp-port","lan","udp",DNS_PEER,54,LAN_PEER,"lan0","wan0"),
    ("peer","lan","tcp",DENIED_PEER,443,LAN_PEER,"lan0","wan0"),
    ("unsolicited","wan","tcp",LAN_PEER,5555,WAN_PEER,"wan0","lan0"),
    ("spoof-lan","lan","tcp",WAN_PEER,443,SPOOF_LAN,"lan0","wan0"),
    ("spoof-wan","wan","tcp",LAN_PEER,5555,SPOOF_WAN,"wan0","lan0"),
    ("ipv-six","lan","tcp",IP6_PEER,443,IP6_LAN,"lan0","wan0"),
)

def require(cond, msg):
    if not cond:
        raise RuntimeError(msg)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def ns_token(kind="net"):
    return os.readlink(f"/proc/self/ns/{kind}")

def host_globals():
    result = {}
    for name in GLOBAL_NAMES:
        val = Path("/proc/sys/net/netfilter", name).read_text().strip()
        require(val.isdecimal(), "global conntrack value unavailable")
        result[name] = val
    return result

def plain(args, *, expect=0, timeout=15, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if expect == "failure":
        require(result.returncode != 0, f"unexpected success: {args}")
    else:
        require(result.returncode == expect,
                f"command failed {result.returncode}: {args}: {result.stderr[:2000]}")
    return result.stdout

def verify_plan(plan_dir):
    raw = POLICY.read_bytes()
    canonical = (plan_dir / "canonical.policy").read_bytes()
    nft = (plan_dir / "rules.nft").read_bytes()
    report_raw = (plan_dir / "plan.json").read_bytes()
    report = json.loads(report_raw)
    require(sha(raw) == POLICY_SHA == sha(canonical), "exact fixture policy changed")
    require(sha(nft) == NFT_SHA, "exact reviewed nft fixture changed")
    require(report["source_sha256"] == report["canonical_policy_sha256"] == POLICY_SHA
            and report["nft_rules_sha256"] == NFT_SHA, "plan evidence hash mismatch")
    require(report["format"] == "xeo-gateway-offline-plan-v1"
            and report["required_conntrack_max"] == 4096, "unexpected plan format/bound")
    require(report["allow"] == [
        {"protocol": "tcp", "destination": "198.51.100.0/24", "ports": "443-443"},
        {"protocol": "udp", "destination": "192.0.2.53/32", "ports": "53-53"},
    ], "unexpected fixture authority")
    for k in ("kernel_validated", "kernel_applied", "host_network_modified", "conntrack_limit_enforced"):
        require(report[k] is False, f"planner must remain offline: {k}")
    base = report_raw.split(b',\n  "plan_sha256": "', 1)
    require(len(base) == 2 and sha(base[0] + b"\n}\n") == report["plan_sha256"], "plan digest mismatch")
    return nft, report

def safe_diagnostic(value):
    """Bounded CI-public diagnostic, no arbitrary environment or file dumps.
    Control characters are normalized and secret-like lines suppressed.
    JSON encoding keeps embedded text out of workflow command syntax.
    """
    if not isinstance(value,str):
        return ""
    lines=[]
    source_lines=value.splitlines()
    selected=source_lines if len(source_lines)<=24 else source_lines[:8]+["[diagnostic lines omitted]"]+source_lines[-15:]
    for line in selected:
        if re.search(r'(?i)(password|credential|secret|authorization:|access[_ -]?token|private[_ -]?key|api[_ -]?key)',line):
            lines.append("[redacted diagnostic line]")
            continue
        # These are runner-local build paths, not diagnostic semantics.
        line=re.sub(r"/home/runner/[^\s\"']+", '[runner-path]',line)
        line=re.sub(r"/tmp/xeo-gateway-ci-root-[^\s\"']+", '[fixture-path]',line)
        line=''.join(c if 32<=ord(c)<127 else '?' for c in line)
        lines.append(line[:600])
    return "\n".join(lines)[:2400]


def public_receipt(base,result):
    """Report only explicit synthetic fixture fields, not process environment."""
    receipt={"status":base["status"],"deployment_ready":False,
             "conntrack_limit_enforced":False}
    fixture=base.get("fixture")
    if isinstance(fixture,dict):
        receipt["fixture_phase"]=safe_diagnostic(fixture.get("phase",""))
        checks=fixture.get("checks")
        receipt["completed_check_names"]=sorted(
            k for k in checks if isinstance(k,str) and re.fullmatch(r"[a-z0-9_]{1,80}",k)
        )[:32] if isinstance(checks,dict) else []
    receipt["global_conntrack_unchanged"]=base.get("global_conntrack_unchanged",False) is True
    receipt["host_forwarding_unchanged"]=base.get("host_forwarding_unchanged",False) is True
    receipt["host_tcp_loose_unchanged"]=base.get("host_tcp_loose_unchanged",False) is True
    if base["status"]!="passed":
        receipt["phase"]=base.get("phase","outer")
        receipt["error"]=safe_diagnostic(base.get("error",""))
        receipt["isolated_exit"]=base.get("isolated_exit")
        if isinstance(fixture,dict):
            receipt["fixture_error"]=safe_diagnostic(fixture.get("error",""))
        elif result is not None:
            # If unshare or the inner launcher failed before a structured
            # receipt, expose a limited sanitized failure excerpt only.
            receipt["launcher_error_excerpt"]=safe_diagnostic(result.stderr)
    return receipt


def emit_synthetic_ast(base):
    """Diagnostic-only exact rows from a successful synthetic fixture.

    Never inspect host rules or arbitrary namespaces. Bound the public output;
    retain the full original actual_ruleset in the existing private artifact.
    """
    require(base.get("status")=="passed","no successful isolated fixture AST")
    f=base["fixture"]
    require(f.get("status")=="passed" and f.get("nft_rules_sha256")==NFT_SHA
            and f.get("checks",{}).get("exact_new_tables_and_duplicate_denial") is True
            and "actual_denied_flow_captures" in f.get("checks",{}),
            "no verified synthetic installed-rule inventory")
    actual=f["actual_ruleset"]
    require(set(actual)=={"nftables"} and len(actual["nftables"])==22,
            "unexpected synthetic AST inventory")
    rows=actual["nftables"]
    kinds=[next(iter(x)) for x in rows if isinstance(x,dict) and len(x)==1]
    require(len(kinds)==len(rows) and kinds.count("metainfo")==1
            and kinds.count("table")==2 and kinds.count("chain")==2
            and kinds.count("rule")==17,"unexpected synthetic AST row kinds")
    def safe(v,depth=0):
        require(depth<=16,"synthetic AST nesting exceeds bound")
        if isinstance(v,str):
            require(len(v)<=512 and all(32<=ord(c)<127 for c in v),"nonprintable synthetic AST value")
        elif isinstance(v,dict):
            require(len(v)<=32,"synthetic AST object exceeds bound")
            for k,x in v.items(): safe(k,depth+1);safe(x,depth+1)
        elif isinstance(v,list):
            require(len(v)<=256,"synthetic AST array exceeds bound")
            for x in v:safe(x,depth+1)
        else:
            require(v is None or type(v) in (int,bool),"unsupported synthetic AST value")
    safe(actual)
    encoded=[json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True) for x in rows]
    require(all(len(x)<=4096 for x in encoded) and sum(map(len,encoded))<=32768,
            "synthetic AST diagnostic exceeds bound")
    canonical=json.dumps(actual,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    print("XEO_SYNTHETIC_NFT_AST_V1 SHA256 "+sha(canonical))
    for i,x in enumerate(encoded):
        print(f"XEO_SYNTHETIC_NFT_AST_V1 ROW {i+1}/{len(rows)} {x}")

def run_outer(a):
    require(os.geteuid() != 0, "outer launcher must run as ordinary hosted CI user")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("XEO_GATEWAY_KERNEL_CI") == "1",
            "real gateway fixture is restricted to explicit GitHub-hosted CI")
    require(re.fullmatch(r"[0-9a-f]{40}",os.environ.get("GITHUB_SHA","")) is not None,
            "exact reviewed source SHA required")
    compiler = a.compiler.resolve(strict=True)
    tools = a.tools.resolve(strict=True)
    evidence = a.evidence.resolve(strict=True)
    require(evidence.is_dir(), "existing evidence directory required")
    plan_dir = evidence / "plan"
    plain([str(compiler), "gateway", "plan", str(POLICY), "--output", str(plan_dir)])
    _, plan = verify_plan(plan_dir)
    tokens = {k: ns_token(k) for k in ("net", "mnt", "pid")}
    global_before = host_globals()
    host_forwarding_before = forwarding_state()
    loose_before = Path(LOOSE).read_text().strip()
    require(loose_before in ("0", "1"), "unexpected host tcp_loose state")
    base = dict(format="xeo-gateway-kernel-fixture-v1", source_commit=os.environ.get("GITHUB_SHA"),
                compiler_sha256=sha(compiler.read_bytes()), policy_sha256=POLICY_SHA,
                nft_rules_sha256=NFT_SHA, plan_sha256=plan["plan_sha256"],
                host_namespace=tokens, host_conntrack_before=global_before,
                host_tcp_loose_before=loose_before, host_forwarding_before=host_forwarding_before, deployment_ready=False,
                conntrack_limit_enforced=False, test_only=True, status="failed",phase="isolated-launch")
    result = None
    try:
        cmd = ["/usr/bin/sudo", "-n", "--", UNSHARE, "--mount", "--net", "--pid", "--fork",
               "--mount-proc", "--propagation", "private", "--", PYTHON, str(HERE),
               "--inside", str(plan_dir), str(tools), tokens["net"], tokens["mnt"], tokens["pid"],
               json.dumps(global_before, sort_keys=True)]
        if a.rules_verifier is not None:
            cmd += ["--rules-verifier", str(a.rules_verifier.resolve(strict=True))]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=150)
        base["phase"]="isolated-receipt"
        (evidence / "isolated-stdout.json").write_text(result.stdout)
        (evidence / "isolated-stderr.log").write_text(result.stderr)
        base["isolated_exit"] = result.returncode
        base["fixture"] = json.loads(result.stdout)
        require(result.returncode == 0 and base["fixture"]["status"] == "passed",
                "isolated namespace kernel fixture failed")
        base["status"] = "passed"
    except Exception as e:
        base["error"] = str(e)
    finally:
        # Host reads only. The per-namespace fixture has no writer for these.
        try:
            base["host_conntrack_after"] = host_globals()
            base["host_tcp_loose_after"] = Path(LOOSE).read_text().strip()
            base["host_forwarding_after"] = forwarding_state()
            base["host_forwarding_unchanged"] = base["host_forwarding_after"] == host_forwarding_before
            base["global_conntrack_unchanged"] = base["host_conntrack_after"] == global_before
            base["host_tcp_loose_unchanged"] = base["host_tcp_loose_after"] == loose_before
            if not all(base[k] for k in ("global_conntrack_unchanged","host_tcp_loose_unchanged","host_forwarding_unchanged")):
                base["status"] = "failed"
                base["error"] = "host readback changed; no deployment approval"
        except Exception as e:
            base["status"] = "failed"
            base["error"] = "host final readback unavailable: " + str(e)
        (evidence / "kernel-acceptance.json").write_text(json.dumps(base, indent=2, sort_keys=True) + "\n")
        print(json.dumps(public_receipt(base,result),sort_keys=True))
        if base["status"]=="passed":
            emit_synthetic_ast(base)
    return 0 if base["status"] == "passed" else 1

class Namespace:
    """A holder we create inside the private PID namespace; pin its netns fd."""
    def __init__(self, name, excluded, host_net, outer):
        self.name = name
        self.host_net, self.outer, self.pid_token = host_net, outer, ns_token("pid")
        self.holder = subprocess.Popen([UNSHARE, "--net", "--", "/usr/bin/sleep", "180"])
        self.fd = None
        try:
            path = f"/proc/{self.holder.pid}/ns/net"
            deadline = time.monotonic() + 3
            while time.monotonic()<deadline:
                require(self.holder.poll() is None, "holder exited before isolation")
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                    token = os.readlink(f"/proc/self/fd/{fd}")
                except FileNotFoundError:
                    time.sleep(.01)
                    continue
                if token not in excluded:
                    self.fd, self.token = fd, token
                    break
                os.close(fd)
                time.sleep(.01)
            require(self.fd is not None, "failed to create distinct pinned network namespace")
            require(self.run(["/usr/bin/readlink", "/proc/self/ns/net"]).strip() == self.token,
                    "nsenter did not enter exact pinned namespace")
        except Exception:
            self.close()
            raise
    def command(self,args):
        require(self.fd is not None and self.holder.poll() is None, "fixture namespace holder not live")
        return [NSENTER, f"--net=/proc/self/fd/{self.fd}", "--", *args]
    def run(self,args,*,expect=0,timeout=15):
        return plain(self.command(args),expect=expect,timeout=timeout,pass_fds=(self.fd,))
    def spawn(self,args,**kwargs):
        return subprocess.Popen(self.command(args),pass_fds=(self.fd,),**kwargs)
    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self.holder.poll() is None:
            self.holder.terminate()
            try:
                self.holder.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.holder.kill()
                self.holder.wait()

def tool_path(root,name):
    for parent in ("usr/sbin","usr/bin","sbin","bin"):
        p=root/parent/name
        if p.is_file():
            require(p.resolve().is_relative_to(root), "tool executable escaped extracted packages")
            return str(p.resolve())
    raise RuntimeError(f"missing extracted Ubuntu tool: {name}")

def tool_cmd(root,name,*args):
    # Restrict the extracted-package library path to that tool process.
    return ["/usr/bin/env", "LC_ALL=C", f"LD_LIBRARY_PATH={root}/usr/lib/x86_64-linux-gnu:{root}/lib/x86_64-linux-gnu",
            tool_path(root,name), *args]

def get_sys(ns,path):
    return ns.run(["/usr/bin/cat",path]).strip()

def set_sys(ns,path,value):
    require(path in ALLOWED_SYSCTLS, "refused non-namespaced or unknown sysctl")
    # Verify the exact token again *inside* before writing a known per-netns key.
    code = (
        "import os,pathlib,sys\n"
        "if os.readlink('/proc/self/ns/net') != sys.argv[1]: raise SystemExit('wrong sysctl namespace')\n"
        "p=pathlib.Path(sys.argv[2])\n"
        "p.write_text(sys.argv[3]+'\\n')\n"
        "if p.read_text().strip()!=sys.argv[3]: raise SystemExit('sysctl readback mismatch')\n"
    )
    ns.run([PYTHON,"-c",code,ns.token,path,str(value)])

def forwarding_state(ns=None):
    values=[get_sys(ns,p) if ns is not None else Path(p).read_text().strip() for p in FORWARDING]
    require(all(v in ("0","1") for v in values),"unexpected forwarding sysctl state")
    return values

def require_disconnected_gateway(g):
    # A newly created, pinned G may inherit enabled forwarding defaults.
    # Only permit resetting them while the namespace has no non-loopback
    # interfaces and no nonlocal route in *any* IPv4/IPv6 routing table.
    require(g.run(["/usr/bin/readlink","/proc/self/ns/net"]).strip()==g.token
            and g.token not in (g.host_net,g.outer),"wrong initial gateway namespace")
    links=json.loads(g.run([IP,"-j","link","show"]))
    require(len(links)==1 and links[0].get("ifname")=="lo"
            and "LOOPBACK" in links[0].get("flags",[]),"gateway not disconnected (non-loopback link)")
    for family,loopback in (("-4",ipaddress.ip_network("127.0.0.0/8")),("-6",ipaddress.ip_network("::1/128"))):
        routes=json.loads(g.run([IP,family,"-j","route","show","table","all"]))
        for route in routes:
            require(route.get("type") in ("local","broadcast") and route.get("dev")=="lo"
                    and "gateway" not in route and "nexthops" not in route
                    and ipaddress.ip_network(route.get("dst","default"),strict=False).subnet_of(loopback),
                    "gateway contains nonlocal route before forwarding reset")

def initialize_disconnected_forwarding(g,l,w,base):
    require_disconnected_gateway(g)
    inherited=forwarding_state(g)
    siblings_before=[forwarding_state(n) for n in (l,w)]
    outer_before=forwarding_state()
    base["initial_forwarding_inherited"]=inherited
    base["initial_sibling_forwarding"]=siblings_before
    base["initial_outer_forwarding"]=outer_before
    for path in FORWARDING:
        set_sys(g,path,0)
    require(forwarding_state(g)==["0","0"],"gateway forwarding not initially disabled")
    require_disconnected_gateway(g)
    require([forwarding_state(n) for n in (l,w)]==siblings_before
            and forwarding_state()==outer_before,"initial reset changed other namespace forwarding")
    base["initial_forwarding_after"]=forwarding_state(g)
    base["initial_sibling_forwarding_after"]=[forwarding_state(n) for n in (l,w)]
    base["initial_outer_forwarding_after"]=forwarding_state()
    base["checks"]["disconnected_gateway_forwarding_disabled"]=True
    return siblings_before,outer_before

def list_rules(ns,tools):
    return json.loads(ns.run(tool_cmd(tools,"nft","-j","list","ruleset")))

def tables(rules):
    return {(e["table"]["family"],e["table"]["name"]) for e in rules["nftables"] if "table" in e}

def rows(rules,key):
    return [e[key] for e in rules["nftables"] if key in e]

def route_to(ns,destination,source,via,device):
    r=json.loads(ns.run([IP,"-j","route","get",destination,"from",source]))
    require(len(r)==1 and r[0].get("dev")==device and r[0].get("gateway")==via,
            f"target not routed through gateway: {r}")
    return r[0]

def wait_line(proc, stream, pattern, seconds=4):
    # Raw bounded reads avoid buffered readline/select races and partial-line
    # blocking. Readiness happens before any fixture client sends a packet.
    end=time.monotonic()+seconds
    captured=b""
    marker=pattern.encode("utf-8")
    while time.monotonic()<end and len(captured)<8192:
        if select.select([stream],[],[],max(0,end-time.monotonic()))[0]:
            fragment=os.read(stream.fileno(),min(4096,8192-len(captured)))
            if not fragment:
                break
            captured+=fragment
            for line in captured.splitlines(keepends=True):
                if line.endswith(b"\n") and marker in line:
                    return line.decode("utf-8")
        if proc.poll() is not None:
            break
    raise RuntimeError(f"fixture not ready: {captured[:1000]!r}")

def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        return proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.communicate(timeout=3)

def fixture_nonce(nonce):
    require(re.fullmatch(r"[a-z-]{1,40}",nonce), "invalid fixture nonce")
    return nonce

def client(ns,proto,host,port,nonce,source=None):
    fixture_nonce(nonce)
    args=[PYTHON,str(HERE),"--client",ns.token,ns.host_net,ns.outer,ns.pid_token,proto,host,str(port),nonce,source or "-"]
    return json.loads(ns.run(args,timeout=4))

def server(ns,proto,host,port):
    p=ns.spawn([PYTHON,str(HERE),"--server",ns.token,ns.host_net,ns.outer,ns.pid_token,proto,host,str(port)],
               stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        line=wait_line(p,p.stdout,'"ready": true')
        require(json.loads(line)=={"ready":True,"host":host,"port":port,"proto":proto},
                "unexpected listener readiness")
        return p
    except Exception:
        stop(p)
        raise

def capture(ns,tools,device,direction,proto,host,port,source=None):
    flt=f"{proto} and dst host {host} and dst port {port}"
    if source is not None:
        flt+=f" and src host {source}"
    p=ns.spawn(tool_cmd(tools,"tcpdump","-Z","root","-i",device,"-Q",direction,"-c","1","-s","128","-nn","-l",flt),
               stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        wait_line(p,p.stderr,"listening on")
        return p
    except Exception:
        stop(p)
        raise

def assert_denied(snd,g,tools,proto,host,port,source,ingress,egress,nonce):
    a=capture(g,tools,ingress,"in",proto,host,port,source)
    b=None
    try:
        b=capture(g,tools,egress,"out",proto,host,port)
        r=client(snd,proto,host,port,nonce,source)
        require(r["status"]=="timeout","denied fixture must time out, not fail before sending or succeed")
        time.sleep(.08)
    finally:
        ia,ie=stop(a)
        ob,oe=stop(b) if b is not None else ("","")
    require(a.returncode==0 and b.returncode==0,"packet capture failed after readiness")
    require(re.search(r"(?m)^1 packet captured$",ie) is not None and
            re.search(r"(?m)^0 packets dropped by kernel$",ie) is not None,
            "ingress capture did not confirm one observed packet and zero dropped by kernel")
    require(re.search(r"(?m)^0 packets captured$",oe) is not None and
            re.search(r"(?m)^0 packets received by filter$",oe) is not None and
            re.search(r"(?m)^0 packets dropped by kernel$",oe) is not None,
            "egress capture did not confirm zero matches and zero kernel drops")
    require(ia.strip() and " > " in ia and source in ia, "no exact source ingress capture; cannot claim firewall deny")
    require(not ob.strip(), "denied packet was seen leaving the gateway")
    return {"client":r,"ingress_capture":ia.strip(),"egress_capture":ob.strip(),
            "ingress_capture_status":a.returncode,"egress_capture_status":b.returncode,
            "ingress_capture_summary":ie.strip(),"egress_capture_summary":oe.strip()}

def setup_links(outer,g,l,w):
    require(ns_token()==outer, "link creation not in verified outer namespace")
    require({x["ifname"] for x in json.loads(plain([IP,"-j","link","show"]))}=={"lo"},
            "outer namespace not empty; no link changes")
    # Only virtual interfaces created in this isolated outer namespace are moved.
    for a,b,ns_a,ns_b in [("lan0","lan-peer",g,l),("wan0","wan-peer",g,w)]:
        plain([IP,"link","add",a,"type","veth","peer","name",b])
        require(ns_a.holder.poll() is None and ns_b.holder.poll() is None,"fixture holder died")
        plain([IP,"link","set",a,"netns",str(ns_a.holder.pid)])
        plain([IP,"link","set",b,"netns",str(ns_b.holder.pid)])
    for ns,devs in [(g,["lan0","wan0"]),(l,["lan-peer"]),(w,["wan-peer"])]:
        require({x["ifname"] for x in json.loads(ns.run([IP,"-j","link","show"]))}=={"lo",*devs},
                "unexpected non-fixture network interface")
        for dev in ["lo",*devs]:
            ns.run([IP,"link","set",dev,"up"])
    for ns,dev,address in [
        (g,"lan0",LAN_GATE+"/24"),(l,"lan-peer",LAN_PEER+"/24"),
        (g,"wan0",WAN_GATE+"/24"),(w,"wan-peer",WAN_PEER+"/24"),
        (w,"wan-peer",DNS_PEER+"/32"),(w,"wan-peer",DENIED_PEER+"/32"),
        (l,"lan-peer",SPOOF_LAN+"/32"),(w,"wan-peer",SPOOF_WAN+"/32")]:
        ns.run([IP,"addr","add",address,"dev",dev])
    l.run([IP,"route","add","default","via",LAN_GATE,"dev","lan-peer"])
    w.run([IP,"route","add","10.20.0.0/24","via",WAN_GATE,"dev","wan-peer"])
    for dest in (DNS_PEER,DENIED_PEER):
        g.run([IP,"route","add",dest+"/32","via",WAN_PEER,"dev","wan0"])
    for ns,dev,address in [(g,"lan0","fd00:20::1/64"),(l,"lan-peer",IP6_LAN+"/64"),
                           (g,"wan0","fd00:30::1/64"),(w,"wan-peer",IP6_PEER+"/64")]:
        ns.run([IP,"-6","addr","add",address,"dev",dev,"nodad"])
    l.run([IP,"-6","route","add","fd00:30::/64","via","fd00:20::1","dev","lan-peer"])
    w.run([IP,"-6","route","add","fd00:20::/64","via","fd00:30::1","dev","wan-peer"])

def isolated(a):
    plan_dir,tools,host_net,host_mnt,host_pid,global_json=a.inside
    # Must be the PID 1 of a new private PID/mount/network namespace.
    # Never accept a plain privileged invocation in the runner namespace.
    require(os.geteuid()==0 and os.getpid()==1,
            "inside fixture requires root in newly created private PID namespace")
    outer=ns_token()
    require(outer!=host_net and ns_token("mnt")!=host_mnt and ns_token("pid")!=host_pid,
            "host namespace identity reused, refuse all network operations")
    host_global=json.loads(global_json)
    tools=Path(tools).resolve(strict=True)
    nft,plan=verify_plan(Path(plan_dir))
    base=dict(status="failed",test_only=True,kernel=os.uname().release,
              outer_namespace={"net":outer,"mnt":ns_token("mnt"),"pid":ns_token("pid")},
              plan_sha256=plan["plan_sha256"],nft_rules_sha256=sha(nft),
              conntrack_limit_enforced=False,deployment_ready=False,checks={},phase="create-private-fixture")
    namespaces=[];servers={}
    try:
        # Immutable checked artifact copied into privileged private scratch.
        with tempfile.TemporaryDirectory(prefix="xeo-gateway-ci-root-") as d:
            private=Path(d)/"rules.nft";private.write_bytes(nft);private.chmod(0o400)
            excluded={host_net,outer}
            for name in ("gateway","lan","wan"):
                ns=Namespace(name,excluded,host_net,outer)
                namespaces.append(ns);excluded.add(ns.token)
            g,l,w=namespaces
            base["fixture_netns"]={n.name:n.token for n in namespaces}
            require(len(excluded)==5,"fixture namespace aliases")
            base["phase"]="initial-gateway-state"
            sibling_forwarding,outer_forwarding=initialize_disconnected_forwarding(g,l,w,base)
            require(not tables(list_rules(g,tools)),"initial gateway ruleset not empty")
            # nft check runs actual kernel/parser inside G; never host.
            base["phase"]="kernel-syntax-check"
            base["nft_version"]=g.run(tool_cmd(tools,"nft","--version")).strip()
            base["conntrack_version"]=g.run(tool_cmd(tools,"conntrack","-V")).strip()
            base["tcpdump_version"]=g.run(tool_cmd(tools,"tcpdump","--version")).strip()
            base["iproute2_version"]=g.run([IP,"-Version"]).strip()
            g.run(tool_cmd(tools,"nft","-c","-f",str(private)))
            require(not tables(list_rules(g,tools)),"nft check mutated rules")
            base["checks"]["kernel_syntax"]=True
            # These are global kernel settings, read-only (never written here).
            base["phase"]="conntrack-readonly-and-strict-tcp"
            globals_g={n:get_sys(g,"/proc/sys/net/netfilter/"+n) for n in GLOBAL_NAMES}
            require(globals_g==host_global,"global conntrack settings differ unexpectedly")
            base["observed_global_conntrack"]=globals_g
            base["observed_global_conntrack_modes"]={n:g.run(["/usr/bin/stat","-c","%a","/proc/sys/net/netfilter/"+n]).strip() for n in GLOBAL_NAMES}
            require(get_sys(g,"/proc/sys/net/netfilter/nf_conntrack_count")=="0","initial gateway conntrack not empty")
            base["requested_conntrack_max"]=plan["required_conntrack_max"]
            base["checks"]["requested_conntrack_limit_unenforced"]=True
            # Linux TCP loose is per netns; verify siblings remain unchanged.
            loose_siblings=[get_sys(n,LOOSE) for n in (l,w)]
            require(all(v in ("0","1") for v in [get_sys(g,LOOSE),*loose_siblings]),"bad loose sysctl")
            set_sys(g,LOOSE,0)
            require([get_sys(n,LOOSE) for n in (l,w)]==loose_siblings,"strict TCP setting affected sibling namespace")
            base["checks"]["strict_tcp_tracking_per_namespace"]=True

            # Real conflicting new-table transaction: filter table would be
            # created first, nat table conflicts. Require actual atomic failure.
            base["phase"]="conflicting-atomic-transaction"
            g.run(tool_cmd(tools,"nft","create","table","ip","xeo_gateway_nat_v1"))
            g.run(tool_cmd(tools,"nft","create","chain","ip","xeo_gateway_nat_v1","sentinel"))
            sentinel=list_rules(g,tools)
            require(tables(sentinel)=={("ip","xeo_gateway_nat_v1")},"bad isolated sentinel")
            g.run(tool_cmd(tools,"nft","-f",str(private)),expect="failure")
            require(list_rules(g,tools)==sentinel,"conflicting batch changed isolated ruleset")
            base["checks"]["conflict_atomic_no_partial_filter"]=True
            # Delete only our own test sentinel, never flush any ruleset.
            base["phase"]="new-tables-install-and-verify"
            g.run(tool_cmd(tools,"nft","delete","table","ip","xeo_gateway_nat_v1"))
            require(not tables(list_rules(g,tools)),"sentinel cleanup failed")
            g.run(tool_cmd(tools,"nft","-f",str(private)))
            actual=list_rules(g,tools)
            require(tables(actual)=={("inet","xeo_gateway_filter_v1"),("ip","xeo_gateway_nat_v1")},"installed tables differ")
            chains=rows(actual,"chain")
            require(len(chains)==2 and any(c["family"]=="inet" and c["name"]=="forward" and c["hook"]=="forward" and c["policy"]=="drop" for c in chains)
                    and any(c["family"]=="ip" and c["name"]=="postrouting" and c["type"]=="nat" and c["hook"]=="postrouting" for c in chains),"installed chain scope differs")
            expected_count=sum(line.startswith(b"add rule ") for line in nft.splitlines())
            require(len(rows(actual,"rule"))==expected_count,"installed rule count differs")
            g.run(tool_cmd(tools,"nft","-f",str(private)),expect="failure")
            require(list_rules(g,tools)==actual,"duplicate transaction changed existing tables")
            base["actual_ruleset"]=actual
            base["checks"]["exact_new_tables_and_duplicate_denial"]=True
            if a.rules_verifier is not None:
                base["phase"]="independent-native-readback-verifier"
                from gateway_preflight_fixture import private_tools
                with tempfile.TemporaryDirectory(prefix="xeo-gateway-ci-root-") as vd:
                    provenance=private_tools(Path(vd),tools,host_mnt)
                    try:
                        outer_fd=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
                        try:
                            args=[str(a.rules_verifier),"verify-rules","--policy",str(POLICY),
                                  "--plan",str(plan_dir),"--approve-sha256",POLICY_SHA,
                                  "--namespace-fd",str(g.fd),"--outer-netns-fd",str(outer_fd)]
                            proc=subprocess.run(g.command(args),pass_fds=(g.fd,outer_fd),
                                                capture_output=True,text=True,timeout=20)
                            base["native_rule_verification_exit"]=proc.returncode
                            require(proc.returncode==0,"native ruleset verifier rejected: "+safe_diagnostic(proc.stderr))
                            receipt=json.loads(proc.stdout)
                            require(receipt["status"]=="rules-match" and receipt["rules_checked_twice"] is True
                                    and receipt["approved_policy_sha256"]==POLICY_SHA
                                    and receipt["plan_sha256"]==plan["plan_sha256"]
                                    and receipt["deployment_ready"] is False and receipt["forwarding_changed"] is False,
                                    "native rule verifier receipt mismatch")
                            base["native_rule_verification"]=receipt
                            base["native_rule_verification_tools"]=provenance
                        finally:
                            os.close(outer_fd)
                    finally:
                        if provenance["kind"]=="private-extracted-wrapper":
                            require(ns_token("mnt")!=host_mnt,"wrong mount namespace before private unmount")
                            plain(["/usr/bin/umount","/usr/sbin"])
                require(list_rules(g,tools)==actual and forwarding_state(g)==["0","0"],
                        "native read-only rule verifier changed initial state")
                base["checks"]["native_independent_exact_ruleset_readback"]=True
            base["phase"]="isolated-link-and-route-setup"
            setup_links(outer,g,l,w)
            require(forwarding_state(g)==["0","0"],"forwarding changed before test gate")
            # Test fixture only; deployment remains false because the global
            # conntrack ceiling is not adjustable in an isolated namespace.
            base["phase"]="isolated-forwarding-and-spoof-controls"
            set_sys(g,"/proc/sys/net/ipv4/ip_forward",1)
            set_sys(g,"/proc/sys/net/ipv6/conf/all/forwarding",1)
            # ip_forward can reset router defaults; disable and independently
            # reread rp_filter AFTER that change, so spoof denial isn't merely
            # kernel reverse-path filtering instead of the compiled ruleset.
            rp=[f"/proc/sys/net/ipv4/conf/{k}/rp_filter" for k in ("all","default","lan0","wan0")]
            for path in rp:
                set_sys(g,path,0)
            require(all(get_sys(g,path)=="0" for path in rp),"fixture reverse-path filter not disabled")
            require(get_sys(g,LOOSE)=="0" and [get_sys(n,LOOSE) for n in (l,w)]==loose_siblings,
                    "TCP loose setting changed after enabling forwarding")
            base["checks"]["isolated_forwarding_after_rule_check"]=True
            base["checks"]["rp_filter_disabled_after_forwarding"]=True
            # Every blocked target has an actual listener and independently
            # responds locally before the forwarded attempt. Route checks and
            # packet captures distinguish firewall denial from unreachable targets.
            base["phase"]="local-listener-controls"
            endpoints={"lan":l,"wan":w}
            base["listener_controls"]={}
            for name,endpoint,proto,host,port in READY_TARGETS:
                ns=endpoints[endpoint]
                p=server(ns,proto,host,port);servers[name]=p
                control=client(ns,proto,host,port,"ready-"+name)
                require(control["status"]=="echo" and control["nonce"]=="ready-"+name,"listener control did not respond")
                base["listener_controls"][name]=control
            base["phase"]="verify-actual-routes"
            routes={}
            for dest in (WAN_PEER,DNS_PEER,DENIED_PEER):
                routes[dest]=route_to(l,dest,LAN_PEER,LAN_GATE,"lan-peer")
            routes["spoof-lan"]=route_to(l,WAN_PEER,SPOOF_LAN,LAN_GATE,"lan-peer")
            routes["wan-lan"]=route_to(w,LAN_PEER,WAN_PEER,WAN_GATE,"wan-peer")
            routes["spoof-wan"]=route_to(w,LAN_PEER,SPOOF_WAN,WAN_GATE,"wan-peer")
            routes["ipv6"]=route_to(l,IP6_PEER,IP6_LAN,"fd00:20::1","lan-peer")
            # Verify the actual gateway has a forwarding route to every
            # allowed/denied peer and the LAN return destination.
            for dest,source,ingress,egress in [
                (WAN_PEER,LAN_PEER,"lan0","wan0"),
                (DNS_PEER,LAN_PEER,"lan0","wan0"),
                (DENIED_PEER,LAN_PEER,"lan0","wan0"),
                (LAN_PEER,WAN_PEER,"wan0","lan0"),
                (IP6_PEER,IP6_LAN,"lan0","wan0"),
            ]:
                route=json.loads(g.run([IP,"-j","route","get",dest,"from",source,"iif",ingress]))
                require(len(route)==1 and route[0].get("dev")==egress,
                        f"missing actual forwarding route {dest}: {route}")
                routes["gateway-"+dest]=route[0]
            base["routes"]=routes
            base["phase"]="positive-nat-and-conntrack-tuples"
            positive={}
            for proto,host,port in POSITIVE_TARGETS:
                r=client(l,proto,host,port,"forward-"+proto,LAN_PEER)
                require(r["status"]=="echo" and r["nonce"]=="forward-"+proto and r["peer"]==WAN_GATE,
                        "forwarding/NAT peer or return nonce mismatch")
                positive[proto]=r
            base["checks"]["actual_snat_and_return_nonce"]=positive
            entries=g.run(tool_cmd(tools,"conntrack","-L","-o","extended"))
            for proto,host,port in POSITIVE_TARGETS:
                require(any(proto in line and f"src={LAN_PEER} dst={host}" in line and f"dport={port}" in line
                            and f"src={host} dst={WAN_GATE}" in line and f"sport={port}" in line
                            for line in entries.splitlines()),"conntrack original/reply NAT tuple not observed")
            base["conntrack_before_denials"]=entries
            base["phase"]="denied-packet-captures"
            denied={}
            for name,endpoint,proto,host,port,source,ingress,egress in DENIED_TARGETS:
                ns=endpoints[endpoint]
                denied[name]=assert_denied(ns,g,tools,proto,host,port,source,ingress,egress,"deny-"+name)
            base["checks"]["actual_denied_flow_captures"]=denied
            base["phase"]="final-observation-and-readback"
            base["listener_logs"]={}
            for name,p in list(servers.items()):
                so,se=stop(p);servers.pop(name)
                require(not any("deny-" in line for line in so.splitlines()),"denied nonce reached listener")
                base["listener_logs"][name]=so
            # The max is read-only global, not claimed as policy enforcement.
            base["observed_conntrack_count"]=int(get_sys(g,"/proc/sys/net/netfilter/nf_conntrack_count"))
            require({n:get_sys(g,"/proc/sys/net/netfilter/"+n) for n in GLOBAL_NAMES}==host_global,
                    "global conntrack value changed inside fixture")
            require([forwarding_state(n) for n in (l,w)]==sibling_forwarding
                    and forwarding_state()==outer_forwarding,"fixture changed other namespace forwarding")
            base["final_sibling_forwarding"]=[forwarding_state(n) for n in (l,w)]
            base["final_outer_forwarding"]=forwarding_state()
            base["checks"]["other_namespace_forwarding_unchanged"]=True
            base["status"]="passed"
    except Exception as e:
        base["error"]=str(e)
        traceback.print_exc(file=sys.stderr)
    finally:
        for p in servers.values():
            stop(p)
        for ns in reversed(namespaces):
            ns.close()
        print(json.dumps(base,sort_keys=True))
    return 0 if base["status"]=="passed" else 1

def serve_or_client(mode,args):
    expected,host_ns,outer_ns,pid_ns,proto,host,port,*extra=args
    require(os.geteuid()==0 and ns_token("pid")==pid_ns and os.getpid()!=1,
            "socket fixture requires child of private PID namespace")
    require(expected not in (host_ns,outer_ns) and ns_token()==expected,
            "wrong or host/outer fixture namespace for socket endpoint")
    require(proto in ("tcp","udp"),"unsupported fixture protocol")
    require(host in (LAN_PEER,WAN_PEER,DNS_PEER,DENIED_PEER,IP6_PEER),"unexpected fixture address")
    port=int(port)
    require(port in (443,444,53,54,5555),"unexpected fixture port")
    family=socket.AF_INET6 if ":" in host else socket.AF_INET
    kind=socket.SOCK_STREAM if proto=="tcp" else socket.SOCK_DGRAM
    with socket.socket(family,kind) as s:
        if mode=="server":
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            s.bind((host,port))
            if proto=="tcp":
                s.listen(8)
            print(json.dumps({"ready":True,"host":host,"port":port,"proto":proto}),flush=True)
            s.settimeout(.5)
            deadline=time.monotonic()+100
            accepted=0
            while time.monotonic()<deadline and accepted<12:
                try:
                    if proto=="tcp":
                        conn,addr=s.accept()
                        with conn:
                            conn.settimeout(.8)
                            with conn.makefile("rb") as f:
                                raw=f.readline(128)
                            require(raw.endswith(b"\n"),"bad fixture nonce")
                            nonce=raw[:-1].decode("ascii")
                            conn.sendall((nonce+":"+addr[0]+"\n").encode("ascii"))
                    else:
                        raw,addr=s.recvfrom(128)
                        nonce=raw.decode("ascii")
                        s.sendto((nonce+":"+addr[0]).encode("ascii"),addr)
                    accepted+=1
                    print(json.dumps({"nonce":nonce,"peer":addr[0]}),flush=True)
                except TimeoutError:
                    continue
            return 0
        nonce,source=extra
        fixture_nonce(nonce)
        if source!="-":
            require(source in (LAN_PEER,WAN_PEER,SPOOF_LAN,SPOOF_WAN,IP6_LAN),"unexpected fixture source")
            s.bind((source,0))
        s.settimeout(.8)
        try:
            if proto=="tcp":
                s.connect((host,port))
                s.sendall((nonce+"\n").encode("ascii"))
                with s.makefile("rb") as f:
                    response=f.readline(128).decode("ascii").rstrip("\n")
            else:
                s.sendto(nonce.encode("ascii"),(host,port))
                raw,peer=s.recvfrom(128)
                require(peer[0]==host and peer[1]==port,"UDP response endpoint mismatch")
                response=raw.decode("ascii")
            got,peer=response.split(":",1)
            require(got==nonce,"echo nonce mismatch")
            print(json.dumps({"status":"echo","nonce":got,"peer":peer}))
        except TimeoutError:
            print(json.dumps({"status":"timeout","nonce":nonce}))
        return 0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path)
    p.add_argument("--rules-verifier",type=Path)
    p.add_argument("--tools",type=Path)
    p.add_argument("--evidence",type=Path)
    p.add_argument("--inside",nargs=6)
    p.add_argument("--server",nargs=7)
    p.add_argument("--client",nargs=9)
    a=p.parse_args()
    if a.inside:
        return isolated(a)
    if a.server:
        return serve_or_client("server",a.server)
    if a.client:
        return serve_or_client("client",a.client)
    require(all((a.compiler,a.tools,a.evidence)),"compiler/tools/evidence required")
    return run_outer(a)

if __name__=="__main__":
    sys.exit(main())
