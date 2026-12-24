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
import socket
import time
import subprocess
import sys
import gateway_kernel_fixture as old

POLICY=Path("/approved/policy.xgw")
PLAN=Path("/approved/plan")
PROVISION="/usr/bin/xeo-gateway-provision"
POLICY_SHA="85b15d94c52c5ed546c02ac71da2172afd6c8d3977e9b26bb62ee64d12f40ae7"
PLAN_SHA="1deded2646e49399cd256d1acbf99ae8721274eafd65ea60a17a2e3a63f541f0"
TOOLS=Path("/")
FWD4,FWD6=old.FORWARDING

def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def boot_guard():
    require(os.geteuid()==0 and os.getpid()!=1 and Path("/xeo-disposable-gateway-vm").is_file()
            and "xeo_gateway_disposable=1" in Path("/proc/cmdline").read_text().split()
            and Path("/proc/sys/kernel/random/boot_id").read_text()!=Path("/xeo-runner-boot-id").read_text()
            and os.uname().release==Path("/xeo-expected-kernel").read_text().strip(),
            "not independently booted isolated QEMU guest")
def guard():
    boot_guard()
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
          "--approve-sha256",POLICY_SHA,"--namespace-fd",str(g.fd),"--outer-netns-fd",str(outer_fd)]
    result=subprocess.run(g.command(args),pass_fds=(g.fd,outer_fd),capture_output=True,text=True,timeout=20)
    require(result.returncode==0,"native installed-rule verifier failed: "+old.safe_diagnostic(result.stderr))
    r=json.loads(result.stdout)
    require(r["status"]=="rules-match" and r["approved_policy_sha256"]==POLICY_SHA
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


# Fixed inventory: never receive an address, port or packet payload from
# outside this independently booted synthetic guest.
PORTS=tuple(range(40000,40064))
EXTRA=tuple(range(40064,40068))
def nonce(phase,port):
    i=port-40000
    require(phase in ("fill","assure","probe","retained") and 0<=i<68,"bad fixture flow inventory")
    return old.fixture_nonce(phase+"-"+chr(97+i//26)+chr(97+i%26))

def endpoint_guard(expected,outer,kind):
    boot_guard()
    require(expected!=outer and old.ns_token()==expected and identity_token(current_identity())==expected,
            "wrong saturation endpoint namespace")
    want={"lo","lan-peer"} if kind=="client" else {"lo","wan-peer"}
    links=json.loads(old.plain([old.IP,"-j","link","show"]))
    require({x["ifname"] for x in links}==want,"unexpected saturation endpoint interfaces")

def endpoint_server(expected,outer):
    endpoint_guard(expected,outer,"server")
    signal.signal(signal.SIGINT,lambda *_:sys.exit(0))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((old.DNS_PEER,53));sock.settimeout(.5)
        print(json.dumps({"ready":True,"host":old.DNS_PEER,"port":53,"proto":"udp"}),flush=True)
        deadline=time.monotonic()+95
        received=0
        while time.monotonic()<deadline and received<140:
            try:raw,addr=sock.recvfrom(128)
            except TimeoutError:continue
            name=raw.decode("ascii");old.fixture_nonce(name)
            sock.sendto((name+":"+addr[0]).encode("ascii"),addr)
            print(json.dumps({"nonce":name,"peer":addr[0],"peer_port":addr[1]},sort_keys=True),flush=True)
            received+=1
    return 0

def exchange(sock,phase,port):
    name=nonce(phase,port)
    sock.sendto(name.encode("ascii"),(old.DNS_PEER,53))
    try:raw,peer=sock.recvfrom(128)
    except TimeoutError:return {"status":"timeout","nonce":name,"port":port}
    require(peer==(old.DNS_PEER,53) and raw==f"{name}:{old.WAN_GATE}".encode("ascii"),
            "saturation response endpoint or masqueraded nonce mismatch")
    return {"status":"echo","nonce":name,"port":port,"peer":old.WAN_GATE}

def endpoint_client(expected,outer):
    endpoint_guard(expected,outer,"client")
    socks={}
    def new(port):
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        try:s.bind((old.LAN_PEER,port));s.settimeout(.8)
        except BaseException:s.close();raise
        socks[port]=s
    try:
        print(json.dumps({"ready":True}),flush=True)
        commands=("fill","assure","probe-a","probe-b","probe-c","probe-d","retained","finish")
        for phase in commands:
            require(sys.stdin.readline(32)==phase+"\n","wrong saturation worker phase")
            if phase=="finish":
                print(json.dumps({"closed":True}),flush=True);return 0
            if phase=="fill":
                for port in PORTS:new(port)
                results=[exchange(socks[p],phase,p) for p in PORTS]
            elif phase=="assure":
                results=[exchange(socks[p],phase,p) for p in PORTS]
            elif phase=="retained":
                p=PORTS[0];results=[exchange(socks[p],phase,p)]
            else:
                p=EXTRA[ord(phase[-1])-97];new(p);results=[exchange(socks[p],"probe",p)]
            print(json.dumps({"phase":phase,"results":results},separators=(",",":")),flush=True)
    finally:
        for sock in socks.values():sock.close()
    return 1

def worker_step(worker,phase,want):
    require(worker.poll() is None,"saturation worker not live")
    worker.stdin.write(phase+"\n");worker.stdin.flush()
    row=json.loads(old.wait_line(worker,worker.stdout,'"phase":',seconds=18))
    require(row.get("phase")==phase and len(row.get("results",[]))==len(want),"wrong saturation response inventory")
    require(row["results"]==want,"unexpected saturation response")
    return row["results"]

def expected_echo(phase,port):
    return {"status":"echo","nonce":nonce(phase,port),"port":port,"peer":old.WAN_GATE}
def expected_timeout(port):
    return {"status":"timeout","nonce":nonce("probe",port),"port":port}

def ct_dump(g):
    raw=g.run(old.tool_cmd(TOOLS,"conntrack","-L","-o","extended"))
    require(len(raw)<=32768,"conntrack dump exceeds synthetic bound")
    return raw

def assured_inventory(raw):
    found={}
    for line in raw.splitlines():
        m=re.search(r"\budp\s+17\s+\d+\s+src=10\.20\.0\.2 dst=192\.0\.2\.53 sport=(\d+) dport=53\s+src=192\.0\.2\.53 dst=198\.51\.100\.1 sport=53 dport=(\d+)\s+\[ASSURED\]",line)
        require(m is not None,"unexpected or non-ASSURED conntrack row")
        orig,reply=map(int,m.groups())
        require(orig in PORTS and orig not in found and 1<=reply<=65535,"unexpected conntrack tuple")
        found[orig]=reply
    require(set(found)==set(PORTS) and len(set(found.values()))==64,"missing 64 distinct assured NAT tuples")
    return found

def stats(g):
    raw=g.run(old.tool_cmd(TOOLS,"conntrack","-S"))
    require(len(raw)<=8192 and len(raw.splitlines())==1,"unexpected single-vCPU conntrack stats")
    fields={}
    for entry in raw.split():
        key,value=entry.split("=",1)
        require(key not in fields and value.isdecimal(),"malformed conntrack stats")
        fields[key]=int(value)
    require(fields.get("cpu")==0 and "drop" in fields and "early_drop" in fields,"missing conntrack drop counters")
    return raw,fields

def saturation_probe(g,worker,port):
    a=old.capture(g,TOOLS,"lan0","in","udp",old.DNS_PEER,53,old.LAN_PEER);b=None
    try:
        b=old.capture(g,TOOLS,"wan0","out","udp",old.DNS_PEER,53)
        rows=worker_step(worker,"probe-"+chr(97+port-EXTRA[0]),[expected_timeout(port)])
        time.sleep(.08)
    finally:
        ia,ie=old.stop(a);ob,oe=old.stop(b) if b is not None else ("","")
    require(a.returncode==0 and b.returncode==0,"saturation packet capture failed")
    require(re.search(r"(?m)^1 packet captured$",ie) and re.search(r"(?m)^0 packets dropped by kernel$",ie)
            and all(re.search(r"(?m)^"+x+r"$",oe) for x in
                    ("0 packets captured","0 packets received by filter","0 packets dropped by kernel")),
            "saturation capture summaries mismatch")
    require(re.search(r"\b10\.20\.0\.2\."+str(port)+r" > 192\.0\.2\.53\.53:",ia) and not ob.strip(),
            "saturation exact attempted packet ingress or zero egress missing")
    return {"client":rows[0],"ingress_capture":ia.strip(),"egress_capture":ob.strip(),
            "ingress_capture_status":a.returncode,"egress_capture_status":b.returncode,
            "ingress_capture_summary":ie,"egress_capture_summary":oe}
def run():
    guard()
    outer=old.ns_token()
    outer_fd=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
    require(identity_token(namespace_identity(outer_fd))==outer,"outer namespace identity mismatch")
    r={"status":"failed","scope":"isolated-guest-fixture-only","deployment_ready":False,
       "conntrack_limit_enforced":False,"production_activation":False,"ipv6_activation_attempted":False,
       "fixture_ipv4_activation_attempted":False,"phase":"pinned-synthetic-namespace"}
    ns=[];server=None;worker=None;log=None;g=None;owned=False;passed=False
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
                and apply["apply_attempted"] is True and apply["approved_policy_sha256"]==POLICY_SHA
                and apply["plan_sha256"]==PLAN_SHA and apply["observed_global_conntrack_max"]==64
                and apply["requested_conntrack_max"]==64 and apply["forwarding_enabled"] is False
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
        require(r["global_before"]["nf_conntrack_max"]==64 and old.forwarding_state(g)==["0","0"]
                and old.get_sys(g,old.LOOSE)=="0" and count(g)==0,"inactive prerequisites changed")
        r["phase"]="local-listeners-and-preactivation-denial"
        log=Path("/run/saturation-server.log").open("x+b")
        server=w.spawn(["/usr/bin/python3","-B",str(Path(__file__)),"--server",w.token,outer],
                       stdout=log,stderr=subprocess.PIPE,text=True)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline and server.poll() is None:
            with Path("/run/saturation-server.log").open("rb") as reader:line=reader.readline(256)
            if line.endswith(b"\n"):
                require(json.loads(line)=={"ready":True,"host":old.DNS_PEER,"port":53,"proto":"udp"},
                        "unexpected saturation listener readiness")
                break
            time.sleep(.02)
        else:raise RuntimeError("saturation listener not ready")
        r["listener_control"]=old.client(w,"udp",old.DNS_PEER,53,"ready-saturation")
        require(r["listener_control"]["status"]=="echo" and r["listener_control"]["nonce"]=="ready-saturation",
                "local saturation listener did not respond")
        r["route"]=old.route_to(l,old.DNS_PEER,old.LAN_PEER,old.LAN_GATE,"lan-peer")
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
        r["gateway_route"]=gw_route(g,old.DNS_PEER,old.LAN_PEER,"lan0","wan0")
        r["phase"]="fill-sixty-four-distinct-udp-flows"
        worker=l.spawn(["/usr/bin/python3","-B",str(Path(__file__)),"--client",l.token,outer],
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        require(json.loads(old.wait_line(worker,worker.stdout,'"ready": true'))=={"ready":True},
                "saturation worker readiness mismatch")
        r["fill"]=worker_step(worker,"fill",[expected_echo("fill",p) for p in PORTS])
        r["count_after_fill"]=count(g)
        require(r["count_after_fill"]==64,"initial exact 64 flow count not observed")
        # UDP ASSURED in Linux 6.8 requires traffic after the two-second
        # stream threshold; independently verify actual dump before pressure.
        time.sleep(2.5)
        r["assure"]=worker_step(worker,"assure",[expected_echo("assure",p) for p in PORTS])
        r["assured_before"]=ct_dump(g);before=assured_inventory(r["assured_before"])
        r["count_assured"]=count(g)
        require(r["count_assured"]==64,"assured exact 64 flow count not observed")
        r["stats_before"],first=stats(g)
        r["phase"]="bounded-over-capacity-probes"
        r["probes"]=[]
        previous=first
        for p in EXTRA:
            probe=saturation_probe(g,worker,p)
            probe["stats_after"],current=stats(g)
            probe["count_after"]=count(g)
            r["probes"].append(probe)
            require(current["drop"]>=previous["drop"]+1
                    and current["early_drop"]==previous["early_drop"] and probe["count_after"]==64,
                    "individual capacity probe missing kernel drop or stable count")
            previous=current
        r["stats_after"],last=stats(g)
        require(last["drop"]>=first["drop"]+4 and last["early_drop"]==first["early_drop"],
                "actual kernel drop evidence missing or eviction observed")
        r["assured_after"]=ct_dump(g);r["count_after_probes"]=count(g)
        require(assured_inventory(r["assured_after"])==before and r["count_after_probes"]==64,
                "assured inventory changed under bounded pressure")
        r["retained"]=worker_step(worker,"retained",[expected_echo("retained",PORTS[0])])
        r["assured_final"]=ct_dump(g);r["count_final_active"]=count(g)
        require(assured_inventory(r["assured_final"])==before and r["count_final_active"]==64,
                "retained flow or final quiescent count changed")
        worker.stdin.write("finish\n");worker.stdin.flush()
        require(json.loads(old.wait_line(worker,worker.stdout,'"closed": true'))=={"closed":True}
                and worker.wait(timeout=3)==0,"saturation worker did not close cleanly")
        r["global_active"]=globals_(g)
        require(r["global_active"]==r["global_before"],"guest global settings drift")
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
        if worker is not None and worker.poll() is None:
            try:old.stop(worker)
            except Exception:passed=False
        if server is not None:
            try:
                old.stop(server)
                require(server.returncode==0,"saturation listener did not stop cleanly")
                with Path("/run/saturation-server.log").open("rb") as reader:
                    raw=reader.read(32769)
                require(len(raw)<=32768,"saturation listener log exceeds bound")
                r["listener_log"]=raw.decode("ascii")
                rows=[json.loads(line) for line in r["listener_log"].splitlines()[1:]]
                require(not any(v["nonce"].startswith(("probe-","deny-")) for v in rows),
                        "blocked nonce reached saturation listener")
            except Exception as e:passed=False;r["listener_error"]=str(e)
        if log is not None:log.close()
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
if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1] in ("--server","--client"):
        sys.exit((endpoint_server if sys.argv[1]=="--server" else endpoint_client)(*sys.argv[2:]))
    require(len(sys.argv)==1,"unexpected saturation fixture arguments")
    sys.exit(run())
