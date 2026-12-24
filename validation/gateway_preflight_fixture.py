#!/usr/bin/env python3
"""Separate actual hosted-only preflight gate, no deployed gateway.

This synthetic topology exists only inside a fresh private mount/net/PID
namespace. The candidate binary performs read-only observations. The fixture,
not the candidate, creates veth links/routes and sets only per-netns controls.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

import gateway_kernel_fixture as old

HERE=Path(__file__).resolve()
P=old.POLICY
IP=old.IP
PYTHON=old.PYTHON
FWD=old.FORWARDING
LOOSE=old.LOOSE

def require(ok,msg):
    if not ok: raise RuntimeError(msg)

def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def run_outer(a):
    require(os.geteuid()!=0 and os.environ.get("GITHUB_ACTIONS")=="true"
            and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and os.environ.get("XEO_GATEWAY_KERNEL_CI")=="1"
            and re.fullmatch(r"[0-9a-f]{40}",os.environ.get("GITHUB_SHA","")),
            "restricted to explicit hosted CI ordinary launcher")
    compiler=a.compiler.resolve(strict=True); binary=a.provision.resolve(strict=True)
    tools=a.tools.resolve(strict=True); ev=a.evidence.resolve(strict=True)
    plan=ev/"preflight-plan"
    old.plain([str(compiler),"gateway","plan",str(P),"--output",str(plan)])
    old.verify_plan(plan)
    tokens={k:old.ns_token(k) for k in ("net","mnt","pid")}
    globals_before=old.host_globals()
    forwarding_before=old.forwarding_state()
    loose_before=Path(LOOSE).read_text().strip()
    result=None
    r={"status":"failed","deployment_ready":False,"conntrack_limit_enforced":False,
       "source_commit":os.environ["GITHUB_SHA"],"compiler_sha256":digest(compiler),
       "provision_sha256":digest(binary),"host_forwarding_before":forwarding_before,
       "host_conntrack_before":globals_before,"host_tcp_loose_before":loose_before}
    try:
        cmd=["/usr/bin/sudo","-n","--",old.UNSHARE,"--mount","--net","--pid","--fork",
             "--mount-proc","--propagation","private","--",PYTHON,str(HERE),"--inside",
             str(binary),str(plan),str(tools),tokens["net"],tokens["mnt"],tokens["pid"]]
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
        (ev/"preflight-isolated-stdout.json").write_text(result.stdout)
        (ev/"preflight-isolated-stderr.log").write_text(result.stderr)
        r["isolated_exit"]=result.returncode
        r["fixture"]=json.loads(result.stdout)
        require(result.returncode==0 and r["fixture"]["status"]=="passed","isolated preflight fixture refused or failed")
        r["status"]="passed"
    except Exception as exc:
        r["error"]=str(exc)
    finally:
        r["host_forwarding_after"]=old.forwarding_state()
        r["host_conntrack_after"]=old.host_globals()
        r["host_tcp_loose_after"]=Path(LOOSE).read_text().strip()
        r["host_unchanged"]=(r["host_forwarding_after"]==forwarding_before
            and r["host_conntrack_after"]==globals_before and r["host_tcp_loose_after"]==loose_before)
        if not r["host_unchanged"]:
            r["status"]="failed";r["error"]="host readback mismatch"
        (ev/"preflight-acceptance.json").write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
        f=r.get("fixture",{})
        public={"status":r["status"],"phase":f.get("phase"),
            "fixture_error":old.safe_diagnostic(f.get("error",r.get("error",""))),
            "provision_result":f.get("provision_result"),"apply_result":f.get("apply_result"),"host_unchanged":r["host_unchanged"],
            "deployment_ready":False,"conntrack_limit_enforced":False}
        if r["status"]!="passed" and isinstance(f.get("before"),dict):
            # These are only the explicitly constructed isolated synthetic
            # interfaces/routes, not arbitrary host/environment diagnostics.
            public["synthetic_observation_excerpt"]={
                k:old.safe_diagnostic(json.dumps(f["before"][k],indent=2,sort_keys=True))
                for k in ("links","addr4","addr6","route4","route6","rule4","rule6","nft")
                if k in f["before"]}
        print(json.dumps(public,sort_keys=True))
    return 0 if r["status"]=="passed" else 1

def private_tools(root,toolroot,host_mnt):
    # Prefer genuine standard nft on the hosted image. Otherwise bind a
    # private sbin directory only in the already new private mount namespace.
    require(old.ns_token("mnt")!=host_mnt,"host mount namespace reused")
    nft=Path("/usr/sbin/nft")
    if nft.is_file():
        return {"kind":"standard-installed","nft_sha256":digest(nft),"ip_sha256":digest(Path(IP))}
    sbin=root/"sbin";sbin.mkdir(mode=0o700)
    ip=(Path(IP)).resolve(strict=True);shutil.copy2(ip,sbin/"ip")
    # Root-private copy of the exact package files and dependency tree.
    copied=root/"extracted";shutil.copytree(toolroot,copied,symlinks=True)
    real=Path(old.tool_path(copied,"nft"))
    lib=f"{copied}/usr/lib/x86_64-linux-gnu:{copied}/lib/x86_64-linux-gnu"
    wrapper=sbin/"nft"
    wrapper.write_text("#!/bin/sh\nset -eu\n"
        '[ "$#" -eq 3 ] && [ "$1" = -j ] && [ "$2" = list ] && [ "$3" = ruleset ] || exit 126\n'
        +"exec /usr/bin/env LC_ALL=C LD_LIBRARY_PATH="+shlex.quote(lib)+" "+shlex.quote(str(real))+' "$@"\n')
    wrapper.chmod(0o500)
    proof={"kind":"private-extracted-wrapper","nft_sha256":digest(real),
           "wrapper_sha256":digest(wrapper),"ip_sha256":digest(sbin/"ip"),
           "library_file_sha256":{str(f.relative_to(copied)):digest(f) for f in sorted(copied.rglob("*"))
                                  if f.is_file() and not f.is_symlink() and ".so" in f.name}}
    require(old.ns_token("mnt")!=host_mnt,"host mount namespace reused before private bind")
    old.plain(["/usr/bin/mount","--bind",str(sbin),"/usr/sbin"])
    return proof

def set_test_ipv6_disabled(ns,dev):
    require(dev in ("lan0","wan0"),"unknown test interface")
    # Only these new virtual interfaces, only the pinned G, before link up.
    path=f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6"
    code=("import os,pathlib,sys\n"
          "if os.readlink('/proc/self/ns/net')!=sys.argv[1]: raise SystemExit('wrong test namespace')\n"
          "p=pathlib.Path(sys.argv[2]);p.write_text('1\\n')\n"
          "if p.read_text().strip()!='1': raise SystemExit('IPv6 test setting mismatch')\n")
    ns.run([PYTHON,"-c",code,ns.token,path])

def snapshot(g):
    args=(
        ("links",["-j","link","show"]),
        ("addr4",["-j","-4","addr","show"]),("addr6",["-j","-6","addr","show"]),
        ("route4",["-j","-4","route","show","table","all"]),("route6",["-j","-6","route","show","table","all"]),
        ("rule4",["-j","-4","rule","show"]),("rule6",["-j","-6","rule","show"]))
    out={n:json.loads(g.run([IP,*a])) for n,a in args}
    out["nft"]=json.loads(g.run(["/usr/sbin/nft","-j","list","ruleset"]))
    out["forwarding"]=old.forwarding_state(g)
    out["conntrack_count"]=old.get_sys(g,"/proc/sys/net/netfilter/nf_conntrack_count")
    out["tcp_loose"]=old.get_sys(g,LOOSE)
    out["global_conntrack"]={k:old.get_sys(g,"/proc/sys/net/netfilter/"+k) for k in old.GLOBAL_NAMES}
    return out

def isolated(args):
    binary,plan,tools,host_net,host_mnt,host_pid=args
    require(os.geteuid()==0 and os.getpid()==1 and old.ns_token()!=host_net
            and old.ns_token("mnt")!=host_mnt and old.ns_token("pid")!=host_pid,
            "private PID1/mount/net namespace required")
    outer=old.ns_token()
    r={"status":"failed","phase":"private-tool-setup","deployment_ready":False,"conntrack_limit_enforced":False}
    g=None;outer_fd=None
    try:
        with tempfile.TemporaryDirectory(prefix="xeo-gateway-preflight-root-") as tmp:
            root=Path(tmp)
            r["tool_provenance"]=private_tools(root,Path(tools),host_mnt)
            try:
                old.verify_plan(Path(plan))
                r["phase"]="disconnected-virtual-topology"
                outer_fd=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
                g=old.Namespace("gateway",{host_net,outer},host_net,outer)
                old.require_disconnected_gateway(g)
                outer_forward=old.forwarding_state()
                for path in FWD: old.set_sys(g,path,0)
                require(old.forwarding_state(g)==["0","0"] and old.forwarding_state()==outer_forward,
                        "initial synthetic forwarding reset failed or escaped")
                for dev,peer,addr in (("lan0","lan-peer","10.20.0.1/24"),("wan0","wan-peer","198.51.100.1/24")):
                    require(old.ns_token()==outer and outer!=host_net,"wrong outer namespace before veth")
                    old.plain([IP,"link","add",peer,"type","veth","peer","name",dev])
                    old.plain([IP,"link","set",dev,"netns",str(g.holder.pid)])
                    set_test_ipv6_disabled(g,dev)
                    g.run([IP,"addr","add",addr,"brd","+","dev",dev])
                    g.run([IP,"link","set",dev,"up"])
                    old.plain([IP,"link","set",peer,"up"])
                g.run([IP,"link","set","lo","up"])
                g.run([IP,"route","add","default","via","198.51.100.10","dev","wan0"])
                old.set_sys(g,LOOSE,0)
                r["phase"]="observe-exact-fresh-state"
                before=snapshot(g);r["before"]=before
                require(before["forwarding"]==["0","0"] and before["conntrack_count"]=="0" and before["tcp_loose"]=="0",
                        "bad synthetic prerequisite")
                indices={x["ifname"]:x["ifindex"] for x in before["links"]}
                argv=[binary,"preflight","--policy",str(P),"--plan",plan,"--approve-sha256",old.POLICY_SHA,
                      "--namespace-fd",str(g.fd),"--outer-netns-fd",str(outer_fd),
                      "--lan-address","10.20.0.1/24","--wan-address","198.51.100.1/24",
                      "--wan-next-hop","198.51.100.10","--ingress-index",str(indices["lan0"]),
                      "--egress-index",str(indices["wan0"])]
                r["phase"]="actual-read-only-provisioner"
                proc=subprocess.run(g.command(argv),pass_fds=(g.fd,outer_fd),capture_output=True,text=True,timeout=90)
                r["provision_stdout"]=proc.stdout;r["provision_stderr"]=proc.stderr;r["provision_exit"]=proc.returncode
                # The output must be a real result after both topology snapshots,
                # not merely an arbitrary early nonzero exit on the oversized ceiling.
                receipt=json.loads(proc.stdout);r["provision_result"]=receipt
                max_value=int(before["global_conntrack"]["nf_conntrack_max"])
                expect_refused=max_value>4096
                require(receipt["status"]==("refused-global-ceiling" if expect_refused else "observed-prerequisites")
                        and proc.returncode==(1 if expect_refused else 0)
                        and receipt["observed_global_conntrack_max"]==max_value
                        and receipt["requested_conntrack_max"]==4096 and receipt["topology_checked_twice"] is True
                        and receipt["approved_policy_sha256"]==old.POLICY_SHA
                        and receipt["ingress_index"]==indices["lan0"] and receipt["egress_index"]==indices["wan0"],
                        "preflight result did not reach exact resource gate")
                for k in ("deployment_ready","conntrack_limit_enforced","kernel_applied","forwarding_enabled","host_network_modified"):
                    require(receipt[k] is False,"preflight claimed deployment")
                r["phase"]="actual-inactive-apply-excessive-ceiling-denial"
                # No same-kernel positive apply or global-limit adjustment.
                # Require actual high global max; if the hosted configuration
                # changes, refuse rather than run an unintended apply.
                require(expect_refused,"host test requires naturally excessive global conntrack max")
                lease_path=root/"apply-lease"
                lease_fd=os.open(lease_path,os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_CLOEXEC,0o600)
                try:
                    nm=os.fstat(g.fd)
                    correct=f"xeo-gateway-lease-v1\nnamespace {nm.st_dev}:{nm.st_ino}\n".encode("ascii")
                    wrong=correct[:-2]+(b"0" if correct[-2:-1]!=b"0" else b"1")+b"\n"
                    os.write(lease_fd,wrong)
                    apply_args=argv.copy();apply_args[1]="apply-inactive"
                    apply_args+=["--lease-fd",str(lease_fd)]
                    def attempt(args):
                        return subprocess.run(g.command(args),pass_fds=(g.fd,outer_fd,lease_fd),
                                              capture_output=True,text=True,timeout=90)
                    invalid=attempt(apply_args)
                    require(invalid.returncode!=0 and "lease namespace marker differs" in invalid.stderr
                            and not invalid.stdout,"malformed actual lease was not rejected")
                    os.pwrite(lease_fd,correct,0)
                    wrong_hash=apply_args.copy()
                    wrong_hash[wrong_hash.index("--approve-sha256")+1]="0"*64
                    invalid=attempt(wrong_hash)
                    require(invalid.returncode!=0 and "canonical approval hash mismatch" in invalid.stderr
                            and not invalid.stdout,"unapproved actual policy was not rejected")
                    result=attempt(apply_args)
                    r["apply_stdout"]=result.stdout;r["apply_stderr"]=result.stderr;r["apply_exit"]=result.returncode
                    denied=json.loads(result.stdout);r["apply_result"]=denied
                    require(result.returncode==1 and denied["status"]=="refused-global-ceiling"
                            and denied["observed_global_conntrack_max"]==max_value
                            and denied["requested_conntrack_max"]==4096
                            and denied["approved_policy_sha256"]==old.POLICY_SHA
                            and denied["plan_sha256"]==receipt["plan_sha256"],
                            "actual inactive apply did not reach exact excessive ceiling gate")
                    for k in ("kernel_applied","apply_attempted","forwarding_enabled","deployment_ready",
                              "conntrack_limit_enforced","replacement_attempted","activation_attempted"):
                        require(denied[k] is False,"negative inactive apply claimed mutation or deployment")
                finally:
                    os.close(lease_fd)
                r["phase"]="unchanged-readback"
                after=snapshot(g);r["after"]=after
                require(before==after and old.forwarding_state()==outer_forward,"read-only provisioner changed fixture state")
                r["status"]="passed"
            finally:
                if r["tool_provenance"]["kind"]=="private-extracted-wrapper":
                    require(old.ns_token("mnt")!=host_mnt,"host mount namespace reused before private unmount")
                    old.plain(["/usr/bin/umount","/usr/sbin"])
    except Exception as exc:
        r["status"]="failed"
        r["error"]=str(exc)
        # Include sanitized synthetic stderr if failure was before receipt.
        if "provision_stderr" in r:r["error"]+=": "+old.safe_diagnostic(r["provision_stderr"])
        if "apply_stderr" in r:r["error"]+=": "+old.safe_diagnostic(r["apply_stderr"])
    finally:
        if g is not None:g.close()
        if outer_fd is not None:os.close(outer_fd)
        print(json.dumps(r,sort_keys=True))
    return 0 if r["status"]=="passed" else 1

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path);p.add_argument("--provision",type=Path)
    p.add_argument("--tools",type=Path);p.add_argument("--evidence",type=Path)
    p.add_argument("--inside",nargs=6)
    a=p.parse_args()
    return isolated(a.inside) if a.inside else run_outer(a)
if __name__=="__main__":sys.exit(main())
