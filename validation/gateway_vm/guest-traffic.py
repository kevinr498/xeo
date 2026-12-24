#!/usr/bin/python3
"""Independent QEMU guest-only test of native-installed inactive rules.

Not a deployment capability, not a native application facility. Reuses
the frozen hosted synthetic echo/route/capture functions, with only IPv4
and pinned named guest netns. No runner host sysctls, sockets or routes.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import gateway_kernel_fixture as old

POLICY=Path("/approved/policy.xgw")
PLAN=Path("/approved/plan")
PROVISION="/usr/bin/xeo-gateway-provision"
PLAN_SHA="5b3818b54eb75515eac0153e1a4958b2c1f1fc37bf05f5fad62500354e566b13"
READY=tuple(row for row in old.READY_TARGETS if row[2] in ("tcp","udp") and ":" not in row[3])
DENIED=tuple(row for row in old.DENIED_TARGETS if ":" not in row[3])
TOOLS=Path("/")
FWD4,FWD6=old.FORWARDING

def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def guard():
    require(os.geteuid()==0 and os.getpid()!=1 and Path("/xeo-disposable-gateway-vm").is_file()
            and "xeo_gateway_disposable=1" in Path("/proc/cmdline").read_text().split()
            and Path("/proc/sys/kernel/random/boot_id").read_text()!=Path("/xeo-runner-boot-id").read_text()
            and os.uname().release==Path("/xeo-expected-kernel").read_text().strip(),
            "not independently booted isolated QEMU guest")
    links=json.loads(old.plain([old.IP,"-j","link","show"]))
    require([x["ifname"] for x in links]==["lo"],"guest outer namespace has nonloopback interface")

# NS_GET_NSTYPE is the Linux nsfs ioctl _IO(0xb7, 0x3). A named
# ip-netns bind mount can have an fd symlink spelling /run/netns/name,
# unlike the anonymous /proc/PID/ns/net spelling net:[inode].
# Authenticate the namespace object, not its mount-path spelling.
NS_GET_NSTYPE=0xb703
CLONE_NEWNET=0x40000000

def namespace_identity(fd):
    require(fcntl.ioctl(fd,NS_GET_NSTYPE)==CLONE_NEWNET,"not a network namespace fd")
    st=os.fstat(fd)
    require(st.st_ino>0,"invalid network namespace inode")
    return st.st_dev,st.st_ino

def identity_token(identity):
    return f"net:[{identity[1]}]"

def current_identity():
    fd=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
    try:return namespace_identity(fd)
    finally:os.close(fd)

# Executed by the existing fixed guest nsenter command, never host-evaluated.
CURRENT_PROBE="""import fcntl,json,os
fd=os.open('/proc/self/ns/net',os.O_RDONLY|os.O_CLOEXEC)
if fcntl.ioctl(fd,0xb703)!=0x40000000: raise SystemExit("wrong namespace type")
st=os.fstat(fd)
print(json.dumps([st.st_dev,st.st_ino,os.readlink('/proc/self/ns/net')]))
os.close(fd)
"""

class PinnedGuest:
    def __init__(self,name,outer,excluded):
        require(name in ("gateway","lan","wan"),"unexpected synthetic namespace")
        self.name=name;self.outer=outer;self.host_net=outer;self.pid_token=old.ns_token("pid")
        self.fd=os.open("/run/netns/"+name,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
        try:
            self.identity=namespace_identity(self.fd)
            self.token=identity_token(self.identity)
            self.outer_identity=current_identity()
            require(identity_token(self.outer_identity)==self.outer
                    and self.identity!=self.outer_identity and self.token not in excluded,
                    "wrong or repeated guest network namespace")
            entered=json.loads(self.run(["/usr/bin/python3","-c",CURRENT_PROBE]))
            require(entered==[*self.identity,self.token],"current namespace identity mismatch")
        except Exception:
            self.close();raise
    def command(self,args):
        require(self.fd is not None and old.ns_token()==self.outer
                and current_identity()==self.outer_identity
                and namespace_identity(self.fd)==self.identity
                and self.identity!=self.outer_identity and self.token!=self.outer,"guest pinned netns identity changed")
        return [old.NSENTER,f"--net=/proc/self/fd/{self.fd}","--",*args]
    def run(self,args,*,expect=0,timeout=15):
        return old.plain(self.command(args),expect=expect,timeout=timeout,pass_fds=(self.fd,))
    def spawn(self,args,**kwargs):
        return subprocess.Popen(self.command(args),pass_fds=(self.fd,),**kwargs)
    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd=None

def globals_(g):
    return {k:int(old.get_sys(g,"/proc/sys/net/netfilter/"+k)) for k in old.GLOBAL_NAMES}
def count(g):
    return int(old.get_sys(g,"/proc/sys/net/netfilter/nf_conntrack_count"))
def verify_rules(g,outer_fd):
    args=[PROVISION,"verify-rules","--policy",str(POLICY),"--plan",str(PLAN),
          "--approve-sha256",old.POLICY_SHA,"--namespace-fd",str(g.fd),"--outer-netns-fd",str(outer_fd)]
    result=subprocess.run(g.command(args),pass_fds=(g.fd,outer_fd),capture_output=True,text=True,timeout=20)
    require(result.returncode==0,"native installed-rule verifier failed: "+old.safe_diagnostic(result.stderr))
    r=json.loads(result.stdout)
    require(r["status"]=="rules-match" and r["approved_policy_sha256"]==old.POLICY_SHA
            and r["plan_sha256"]==PLAN_SHA and r["rules_checked_twice"] is True
            and r["deployment_ready"] is False and r["forwarding_changed"] is False,
            "unexpected native installed-rule evidence")
    return r

def network(g):
    commands=(("links",["-j","link","show"]),
        ("addr4",["-j","-4","addr","show"]),("addr6",["-j","-6","addr","show"]),
        ("route4",["-j","-4","route","show","table","all"]),("route6",["-j","-6","route","show","table","all"]),
        ("rule4",["-j","-4","rule","show"]),("rule6",["-j","-6","rule","show"]))
    return {k:json.loads(g.run([old.IP,*argv])) for k,argv in commands}

def gw_route(g,dest,source,ingress,egress):
    rows=json.loads(g.run([old.IP,"-j","route","get",dest,"from",source,"iif",ingress]))
    require(len(rows)==1 and rows[0].get("dev")==egress,"actual forwarding route missing")
    return rows[0]

def shutdown(g):
    # Always attempt readback/zero-only controls in the positively pinned
    # guest G even if failure interrupted the test after enabling. Never
    # touch L/W/outer/runner forwarding and never modify installed rules.
    failures=[]
    for path in (FWD4,FWD6):
        try:
            if old.get_sys(g,path)!="0":old.set_sys(g,path,0)
        except Exception as e:
            failures.append(str(e))
            try:old.set_sys(g,path,0)
            except Exception as e:failures.append(str(e))
    try:
        values=old.forwarding_state(g)
        return values==["0","0"],values,failures
    except Exception as e:
        failures.append(str(e));return False,None,failures

def interrupted(signum,_frame):
    raise RuntimeError("synthetic traffic test interrupted")

def run():
    guard()
    outer=old.ns_token()
    outer_fd=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
    require(identity_token(namespace_identity(outer_fd))==outer,"outer namespace identity mismatch")
    r={"status":"failed","scope":"isolated-guest-fixture-only","deployment_ready":False,
       "conntrack_limit_enforced":False,"production_activation":False,"ipv6_activation_attempted":False,
       "fixture_ipv4_activation_attempted":False,"phase":"pinned-synthetic-namespace"}
    ns=[];servers={};g=None;owned=False;passed=False
    for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,interrupted)
    try:
        excluded={outer}
        for name in ("gateway","lan","wan"):
            n=PinnedGuest(name,outer,excluded);ns.append(n);excluded.add(n.token)
        g,l,w=ns
        endpoints={"lan":l,"wan":w}
        r["guest_namespaces"]={"outer":outer,"gateway":g.token,"lan":l.token,"wan":w.token}
        for n,want in ((g,{"lo","lan0","wan0"}),(l,{"lo","lan-peer"}),(w,{"lo","wan-peer"})):
            require({x["ifname"] for x in json.loads(n.run([old.IP,"-j","link","show"]))}==want,
                    "unexpected synthetic virtual interface inventory")
        owned=True
        r["phase"]="verify-prior-inactive-install"
        apply=json.loads(Path("/run/apply-receipt.json").read_text())
        require(apply["status"]=="installed-inactive" and apply["kernel_applied"] is True
                and apply["apply_attempted"] is True and apply["approved_policy_sha256"]==old.POLICY_SHA
                and apply["plan_sha256"]==PLAN_SHA and apply["observed_global_conntrack_max"]==4096
                and apply["requested_conntrack_max"]==4096 and apply["forwarding_enabled"] is False
                and apply["activation_attempted"] is False and apply["deployment_ready"] is False
                and apply["conntrack_limit_enforced"] is False,"prior actual inactive receipt not admitted")
        r["prior_apply_receipt"]=apply
        r["rules_before"]=old.list_rules(g,TOOLS)
        r["network_before"]=network(g)
        r["native_before"]=verify_rules(g,outer_fd)
        require(old.list_rules(g,TOOLS)==r["rules_before"],"native read-only verifier changed rules")
        r["other_forwarding_before"]={"outer":old.forwarding_state(),"lan":old.forwarding_state(l),"wan":old.forwarding_state(w)}
        require(all(v==["0","0"] for v in r["other_forwarding_before"].values()),"unexpected other guest forwarding state")
        r["global_before"]=globals_(g)
        require(r["global_before"]["nf_conntrack_max"]==4096 and old.forwarding_state(g)==["0","0"]
                and old.get_sys(g,old.LOOSE)=="0" and count(g)==0,"inactive prerequisites changed")
        r["phase"]="local-listeners-and-preactivation-denial"
        r["listener_controls"]={}
        for name,endpoint,proto,host,port in READY:
            n=endpoints[endpoint];servers[name]=old.server(n,proto,host,port)
            c=old.client(n,proto,host,port,"ready-"+name)
            require(c["status"]=="echo" and c["nonce"]=="ready-"+name,"local listener control did not respond")
            r["listener_controls"][name]=c
        r["routes"]={
            "tcp":old.route_to(l,old.WAN_PEER,old.LAN_PEER,old.LAN_GATE,"lan-peer"),
            "udp":old.route_to(l,old.DNS_PEER,old.LAN_PEER,old.LAN_GATE,"lan-peer"),
            "forbidden-peer":old.route_to(l,old.DENIED_PEER,old.LAN_PEER,old.LAN_GATE,"lan-peer"),
            "spoof-lan":old.route_to(l,old.WAN_PEER,old.SPOOF_LAN,old.LAN_GATE,"lan-peer"),
            "wan-lan":old.route_to(w,old.LAN_PEER,old.WAN_PEER,old.WAN_GATE,"wan-peer"),
            "spoof-wan":old.route_to(w,old.LAN_PEER,old.SPOOF_WAN,old.WAN_GATE,"wan-peer"),
        }
        r["preactivation_denied"]=old.assert_denied(l,g,TOOLS,"udp",old.DNS_PEER,53,old.LAN_PEER,"lan0","wan0","deny-preactivation")
        r["count_before_activation"]=count(g)
        require(r["count_before_activation"]==0 and old.forwarding_state(g)==["0","0"]
                and globals_(g)==r["global_before"] and old.get_sys(g,old.LOOSE)=="0"
                and old.list_rules(g,TOOLS)==r["rules_before"] and network(g)==r["network_before"],
                "preactivation probe changed admitted state; refusing activation")
        r["native_immediately_before_activation"]=verify_rules(g,outer_fd)
        r["phase"]="guest-fixture-explicit-ipv4-activation"
        # Only this test-only guest fixture, after actual native inactive
        # install and verifier/readbacks. Never production code.
        r["fixture_ipv4_activation_attempted"]=True
        old.set_sys(g,FWD4,1)
        require(old.forwarding_state(g)==["1","0"],"guest IPv4-only activation not confirmed")
        rp=[f"/proc/sys/net/ipv4/conf/{x}/rp_filter" for x in ("all","default","lan0","wan0")]
        for path in rp:old.set_sys(g,path,0)
        r["rp_filter_active"]=[old.get_sys(g,path) for path in rp]
        require(r["rp_filter_active"]==["0"]*4 and old.get_sys(g,old.LOOSE)=="0",
                "guest reverse-path or strict TCP test state changed")
        r["active_forwarding"]=old.forwarding_state(g)
        r["native_active"]=verify_rules(g,outer_fd)
        r["rules_active"]=old.list_rules(g,TOOLS);r["network_active"]=network(g)
        require(r["rules_active"]==r["rules_before"] and r["network_active"]==r["network_before"],
                "activation changed verified rules or topology")
        for name,dest,src,ingress,egress in (
            ("tcp",old.WAN_PEER,old.LAN_PEER,"lan0","wan0"),
            ("udp",old.DNS_PEER,old.LAN_PEER,"lan0","wan0"),
            ("peer",old.DENIED_PEER,old.LAN_PEER,"lan0","wan0"),
            ("wan-lan",old.LAN_PEER,old.WAN_PEER,"wan0","lan0")):
            r["routes"]["gateway-"+name]=gw_route(g,dest,src,ingress,egress)
        r["phase"]="actual-positive-nat"
        r["positive"]={}
        for proto,host,port in old.POSITIVE_TARGETS:
            c=old.client(l,proto,host,port,"forward-"+proto,old.LAN_PEER)
            require(c["status"]=="echo" and c["nonce"]=="forward-"+proto and c["peer"]==old.WAN_GATE,
                    "actual masqueraded peer/return nonce mismatch")
            r["positive"][proto]=c
        entries=g.run(old.tool_cmd(TOOLS,"conntrack","-L","-o","extended"))
        for proto,host,port in old.POSITIVE_TARGETS:
            require(any(proto in line and f"src={old.LAN_PEER} dst={host}" in line and f"dport={port}" in line
                        and f"src={host} dst={old.WAN_GATE}" in line and f"sport={port}" in line
                        for line in entries.splitlines()),"actual inverse conntrack NAT tuple absent")
        r["conntrack_after_positive"]=entries
        r["count_after_positive"]=count(g)
        require(0<r["count_after_positive"]<=4096,"unexpected observed synthetic conntrack count")
        r["phase"]="actual-denied-flows"
        r["denied"]={}
        for name,endpoint,proto,host,port,source,ingress,egress in DENIED:
            r["denied"][name]=old.assert_denied(endpoints[endpoint],g,TOOLS,proto,host,port,source,ingress,egress,"deny-"+name)
        r["count_after_denials"]=count(g)
        r["global_active"]=globals_(g)
        require(r["global_active"]==r["global_before"] and 0<=r["count_after_denials"]<=4096,
                "observed guest conntrack settings/count drift")
        passed=True
    except Exception as e:
        r["error"]=str(e)
    finally:
        # Mandatory guest-only cleanup even on any error after ownership
        # of the exact G namespace is established. No production enable
        # or arbitrary table operation; uncertain cleanup is never a pass.
        if owned:
            try:
                ok,values,failures=shutdown(g)
                r["forwarding_shutdown_confirmed"]=ok;r["forwarding_after"]=values;r["shutdown_errors"]=failures
                if not ok:passed=False;r["error"]="guest forwarding shutdown unconfirmed"
                if ok:
                    r["native_after"]=verify_rules(g,outer_fd)
                    r["rules_after"]=old.list_rules(g,TOOLS);r["network_after"]=network(g)
                    r["global_after"]=globals_(g)
                    r["other_forwarding_after"]={"outer":old.forwarding_state(),"lan":old.forwarding_state(l),"wan":old.forwarding_state(w)}
                    require(r["rules_after"]==r["rules_before"] and r["network_after"]==r["network_before"]
                            and r["global_after"]==r["global_before"]
                            and r["other_forwarding_after"]==r["other_forwarding_before"],
                            "guest final rule/topology/settings/other forwarding drift")
            except Exception as e:
                passed=False;r["shutdown_error"]=str(e)
        r["listener_logs"]={}
        for name,p in servers.items():
            try:
                so,se=old.stop(p)
                r["listener_logs"][name]=so
                require(not any("deny-" in line for line in so.splitlines()),"denied nonce reached a listener")
            except Exception as e:
                passed=False;r["listener_error"]=str(e)
        for n in reversed(ns):n.close()
        os.close(outer_fd)
    if passed and r.get("forwarding_shutdown_confirmed") is True:
        r["status"]="passed";r["phase"]="guest-forwarding-disabled-verified"
    if r["status"]!="passed":
        summary={k:r.get(k) for k in ("status","phase","error","shutdown_error",
            "forwarding_shutdown_confirmed","forwarding_after","fixture_ipv4_activation_attempted")}
        for key in ("error","shutdown_error"):
            if isinstance(summary[key],str):summary[key]=old.safe_diagnostic(summary[key])
        print("XEO_VM_TRAFFIC_FAILURE_SUMMARY "+json.dumps(summary,sort_keys=True),file=sys.stderr,flush=True)
    print(json.dumps(r,sort_keys=True))
    return 0 if r["status"]=="passed" else 1
if __name__=="__main__":sys.exit(run())
