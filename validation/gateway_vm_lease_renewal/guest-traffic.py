#!/usr/bin/python3
"""Independent QEMU guest-only test of native-installed inactive rules.

Not a deployment capability, not a native application facility. Reuses
the frozen hosted synthetic echo/route/capture functions, with only IPv4
and pinned named guest netns. No runner host sysctls, sockets or routes.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import select
import socket
import stat
import time
import subprocess
import sys
import gateway_kernel_fixture as old

POLICY=Path("/approved/policy.xgw")
PLAN=Path("/approved/plan")
PROVISION="/usr/bin/xeo-gateway-provision"
PLAN_SHA="5b3818b54eb75515eac0153e1a4958b2c1f1fc37bf05f5fad62500354e566b13"
READY=tuple(row for row in old.READY_TARGETS if row[0] in ("tcp-allowed","tcp-port-denied"))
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


TTL=15
GATE="xeo_fixture_lease"
LIVE="live"
RETAINED_PORT=40000
NEW_PORT=40001
LIVE_PORT=40002
RENEWED_PORT=40003
GATE_BATCH="""create table inet xeo_fixture_lease
create set inet xeo_fixture_lease live { typeof meta nfproto; flags timeout; size 1; timeout 15s; }
create chain inet xeo_fixture_lease gate { type filter hook forward priority -10; policy drop; }
add rule inet xeo_fixture_lease gate meta nfproto @live accept
"""
ARM_BATCH="create element inet xeo_fixture_lease live { ipv4 timeout 15s }\n"
# One atomic delete-existing-and-create batch, never independent operations,
# never add-if-absent, no fallback/retry. Only guest supervisor uses this.
RENEW_BATCH="delete element inet xeo_fixture_lease live { ipv4 }\n"+ARM_BATCH
MIN_RENEW_REMAINING=5
def ticket(expected,issued_ms):
    boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return f"renew-v1 {old.POLICY_SHA} {PLAN_SHA} {boot} {expected} 1 {issued_ms}\n"
def validate_ticket(raw,expected,now):
    require(isinstance(raw,str) and len(raw)<=255 and raw.endswith("\n"),"invalid renewal control frame")
    fields=raw[:-1].split(" ")
    require(len(fields)==7 and re.fullmatch(r"0|[1-9][0-9]{0,16}",fields[-1]) is not None,
            "invalid renewal authorization time")
    issued=int(fields[-1])
    require(raw==ticket(expected,issued) and 0<=now-issued<=1000,"stale or wrong renewal authorization")
    return issued
def millis():return time.monotonic_ns()//1000000
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"))
def exact_json(text):
    require(len(text)<=32768,"fixture nft readback exceeds bound")
    def pairs(rows):
        result={}
        for k,v in rows:
            require(k not in result,"duplicate fixture nft JSON key");result[k]=v
        return result
    def reject(_):raise RuntimeError("unsupported fixture nft JSON number")
    return json.loads(text,object_pairs_hook=pairs,parse_float=reject,parse_constant=reject)
def read_rules(g):
    argv=old.tool_cmd(TOOLS,"nft","-j","list","ruleset")
    return exact_json(g.run(argv) if g is not None else old.plain(argv))
def validate_gate(actual,base):
    # Whole inventory, not a sampled rule. Prior native AST is actual
    # verified before the fixture-only table exists.
    require(set(actual)=={"nftables"} and len(actual["nftables"])==len(base["nftables"])+4,"unexpected composite nft inventory")
    original=[];extra={};handles=set()
    for row in actual["nftables"]:
        require(isinstance(row,dict) and len(row)==1,"malformed composite nft row")
        k,v=next(iter(row.items()))
        if k=="metainfo" or (v.get("name")!=GATE if k=="table" else v.get("table")!=GATE):
            original.append(row);continue
        require(k in ("table","set","chain","rule") and k not in extra
                and type(v["handle"]) is int and v["handle"]>0,"bad fixture gate row")
        if k!="table":
            require(v["handle"] not in handles,"duplicate gate object handle")
            handles.add(v["handle"])
        extra[k]={a:b for a,b in v.items() if a!="handle"}
    require(canon({"nftables":original})==canon(base) and set(extra)=={"table","set","chain","rule"},
            "native rules changed or extra gate inventory")
    require(canon(extra["table"])==canon({"family":"inet","name":GATE})
            and canon(extra["chain"])==canon({"family":"inet","table":GATE,"name":"gate","type":"filter","hook":"forward","prio":-10,"policy":"drop"})
            and canon(extra["rule"])==canon({"family":"inet","table":GATE,"chain":"gate","expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"@live"}},{"accept":None}]}),
            "unexpected fixture gate or hook expression")
    q=extra["set"];elements=q.pop("elem",[])
    typ=q.pop("type",None)
    # Exact nft 1.0.9 observed typed nfproto selector.
    require(typ=="nf_proto",
            "unexpected fixture lease key type")
    require(canon(q)==canon({"family":"inet","table":GATE,"name":LIVE,"flags":["timeout"],"size":1,"timeout":TTL}),
            "unexpected singleton lease set")
    require(isinstance(elements,list) and len(elements)<=1,"extra lease keys")
    if not elements:return None
    item=elements[0]
    require(isinstance(item,dict) and set(item)=={"elem"} and isinstance(item["elem"],dict),"unknown lease element")
    elem=item["elem"]
    # Actual nft 1.0.9 omits the element timeout when it inherits the
    # exact verified set default (15s). No independent per-element
    # override or arbitrary metadata is admitted. Zero remaining seconds
    # is still element-present, never the empty/expired verdict.
    require(set(elem)=={"val","expires"} and elem["val"]=="ipv4"
            and type(elem["expires"]) is int and 0<=elem["expires"]<=TTL,
            "unexpected lease element lifetime or key")
    return elem["expires"]

def diagnostic_gate_rows(value):
    # Fixed synthetic guest-only rows, from the already-read composite.
    # Never inspect host state or execute another kernel operation.
    rows=[]
    for row in value.get("nftables",[]):
        if not isinstance(row,dict) or len(row)!=1:continue
        kind,v=next(iter(row.items()))
        if (kind in ("table","set","chain","rule") and isinstance(v,dict)
                and v.get("family")=="inet" and (v.get("name") if kind=="table" else v.get("table"))==GATE):
            rows.append(row)
    raw=canon(rows)
    require(len(rows)<=4 and len(raw)<=4096,"synthetic lease diagnostic exceeds bound")
    return raw

ARM_DIAGNOSTIC="XEO_VM_LEASE_ARM_DIAGNOSTIC "
def relay_arm_diagnostic(stderr):
    # Preserve the exact bounded JSON rather than losing it in the generic
    # traceback sanitizer. Only this known synthetic marker is relayed.
    matches=[line[len(ARM_DIAGNOSTIC):] for line in stderr.splitlines()
             if line.startswith(ARM_DIAGNOSTIC) and len(line)<=len(ARM_DIAGNOSTIC)+4096]
    if len(matches)!=1:return None
    try:
        rows=exact_json(matches[0])
        raw=diagnostic_gate_rows({"nftables":rows})
        return raw if raw==matches[0] else None
    except (RuntimeError,ValueError,TypeError,AttributeError):return None

def gate_structure(value):
    # Exact object identities and full shape apart from the timed element.
    return canon({"nftables":[{"set":{k:v for k,v in row["set"].items() if k!="elem"}}
            if "set" in row else row for row in value["nftables"]]})
def gate_snapshot(g,base,structure=None):
    value=read_rules(g)
    expires=validate_gate(value,base)
    require(structure is None or gate_structure(value)==structure,"gate objects changed")
    return value,expires

def fixed_nft(g,batch,check=False):
    require(batch in (GATE_BATCH,ARM_BATCH,RENEW_BATCH),"unapproved fixture nft operation")
    args=old.tool_cmd(TOOLS,"nft",*(["-c"] if check else []),"-f","-")
    if g is not None:
        cmd=g.command(args);fds=(g.fd,)
    else:cmd=args;fds=()
    p=subprocess.run(cmd,pass_fds=fds,input=batch,capture_output=True,text=True,timeout=2 if batch==RENEW_BATCH else 12)
    require(p.returncode==0,"fixture-only nft batch refused: "+old.safe_diagnostic(p.stderr))
def endpoint_guard(expected,outer,kind):
    boot_guard()
    require(expected!=outer and old.ns_token()==expected and identity_token(current_identity())==expected,"wrong lease endpoint namespace")
    want={"lo","lan-peer"} if kind=="client" else {"lo","wan-peer"} if kind=="server" else {"lo","lan0","wan0"}
    links=json.loads(old.plain([old.IP,"-j","link","show"]))
    require({x["ifname"] for x in links}==want,"unexpected lease endpoint interfaces")

def supervisor(expected,outer):
    endpoint_guard(expected,outer,"supervisor")
    identity=current_identity()
    # Native apply's same namespace-bound root-private inode; independently
    # open it to create our own OFD, never dup an inherited description.
    path="/run/xeo-gateway-lease"
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        def lease_check():
            m=os.fstat(fd);p=os.stat(path,follow_symlinks=False)
            marker=f"xeo-gateway-lease-v1\nnamespace {identity[0]}:{identity[1]}\n".encode()
            require(stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600
                    and (m.st_dev,m.st_ino)==(p.st_dev,p.st_ino) and m.st_size==len(marker)
                    and os.pread(fd,len(marker),0)==marker and current_identity()==identity,
                    "fixture supervisor lease identity mismatch")
        lease_check();fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);lease_check()
        base=json.loads(Path("/run/installed.nft.json").read_text())
        admitted=json.loads(Path("/run/lease-admitted-network.json").read_text())
        require(hashlib.sha256(POLICY.read_bytes()).hexdigest()==old.POLICY_SHA
                and hashlib.sha256((PLAN/"canonical.policy").read_bytes()).hexdigest()==old.POLICY_SHA
                and json.loads((PLAN/"plan.json").read_bytes())["plan_sha256"]==PLAN_SHA,
                "fixture supervisor policy digest mismatch")
        structure=gate_structure(read_rules(None))
        def admit(renew=False):
            require(current_identity()==identity and old.forwarding_state()==["1","0"]
                    and Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text().strip()=="4096"
                    and Path(old.LOOSE).read_text().strip()=="0","fixture supervisor prerequisite drift")
            current_count=int(Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text())
            require((0<current_count<=4096) if renew else current_count==0,"fixture supervisor flow count drift")
            actual_globals={k:int(Path("/proc/sys/net/netfilter",k).read_text()) for k in old.GLOBAL_NAMES}
            require(canon(actual_globals)==canon(admitted["globals"]),"fixture supervisor global settings drift")
            require(all(Path(f"/proc/sys/net/ipv4/conf/{n}/rp_filter").read_text().strip()=="0" for n in ("all","default","lan0","wan0")),
                    "fixture supervisor rp_filter drift")
            commands=(("links",["-j","link","show"]),("addr4",["-j","-4","addr","show"]),("addr6",["-j","-6","addr","show"]),
                      ("route4",["-j","-4","route","show","table","all"]),("route6",["-j","-6","route","show","table","all"]),
                      ("rule4",["-j","-4","rule","show"]),("rule6",["-j","-6","rule","show"]))
            net={k:json.loads(old.plain([old.IP,*v])) for k,v in commands}
            require(canon(net)==canon(admitted["network"]),"fixture supervisor topology drift")
            raw=read_rules(None);remaining=validate_gate(raw,base)
            require(gate_structure(raw)==structure,"fixture supervisor gate object identity drift")
            require((remaining is not None and remaining>=MIN_RENEW_REMAINING) if renew else remaining is None,
                    "fixture supervisor gate state or remaining margin not admitted")
            lease_check()
            return remaining
        admit();fixed_nft(None,ARM_BATCH,True);admit()
        fixed_nft(None,ARM_BATCH)
        actual=read_rules(None)
        try:
            expires=validate_gate(actual,base)
            require(expires is not None and expires>0,"actual lease arm not confirmed")
        except Exception:
            # This is the genuine armed readback already obtained above,
            # before any subsequent cleanup or expiration. Do not retry,
            # change rules, expose authorization, or continue validation.
            try:print(ARM_DIAGNOSTIC+diagnostic_gate_rows(actual),file=sys.stderr,flush=True)
            except Exception:pass
            raise
        arm_ms=millis()
        print(json.dumps({"armed":True,"observed_ms":arm_ms},separators=(",",":")),flush=True)
        # The only trusted authorization channel is the guest parent's
        # private inherited pipe. No packet-data path; EOF means no renewal.
        raw=sys.stdin.readline(256)
        if not raw:return 1
        received=millis();issued=validate_ticket(raw,expected,received)
        # Consume the authorization before any check or mutation. Unknown
        # acknowledgment/failure terminates, never automatic retry/rearm.
        used=True
        check_before=admit(True);fixed_nft(None,RENEW_BATCH,True)
        old_remaining=admit(True);checked=millis()
        require(used and old_remaining<=check_before and 0<=checked-issued<=3000 and checked-arm_ms<10000,
                "renewal authorization/margin exhausted")
        started=millis()
        fixed_nft(None,RENEW_BATCH)
        observed=read_rules(None)
        try:
            renewed=validate_gate(observed,base);ack=millis();lease_check()
            require(gate_structure(observed)==structure and renewed is not None and renewed>old_remaining
                    and 0<=ack-started<=3000,"renewal result not independently confirmed")
        except Exception:
            try:print(ARM_DIAGNOSTIC+diagnostic_gate_rows(observed),file=sys.stderr,flush=True)
            except Exception:pass
            raise
        print(json.dumps({"renewed":True,"sequence":1,"issued_ms":issued,"received_ms":received,
            "checked_ms":checked,"started_ms":started,"ack_ms":ack,"remaining_before_check":check_before,"remaining_before":old_remaining,
            "remaining_after":renewed},separators=(",",":")),flush=True)
        # Exact replay is refused without invoking any nft command, even
        # check mode. No second authorization for this fixture exists.
        repeated=sys.stdin.readline(256)
        if not repeated:return 1
        require(used and repeated==raw,"unexpected control request after one-use renewal")
        print(json.dumps({"renewal_replay_refused":True,"sequence":1,"observed_ms":millis()},separators=(",",":")),flush=True)
        # No additional control commands or autonomous renewal.
        time.sleep(40)
        return 1
    finally:os.close(fd)

def server_worker(expected,outer):
    endpoint_guard(expected,outer,"server")
    signal.signal(signal.SIGINT,lambda *_:sys.exit(0))
    retained=None
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((old.DNS_PEER,53))
        print(json.dumps({"ready":True}),flush=True)
        deadline=time.monotonic()+85;received=0
        while time.monotonic()<deadline and received<20:
            ready,_,_=select.select([sock,sys.stdin],[],[],.5)
            if sys.stdin in ready:
                command=sys.stdin.readline(32)
                require(command=="reverse\n" and retained is not None,"wrong reverse probe phase")
                sock.sendto(b"lease-reverse:"+old.WAN_GATE.encode(),retained)
                print(json.dumps({"reverse_sent":True,"peer":retained[0],"peer_port":retained[1]}),flush=True)
            if sock in ready:
                raw,addr=sock.recvfrom(128);name=raw.decode("ascii");old.fixture_nonce(name)
                if name in ("lease-retained","lease-assure","lease-renewed"):
                    require(retained is None or retained==addr,"retained NAT peer changed");retained=addr
                sock.sendto(raw+b":"+addr[0].encode(),addr)
                print(json.dumps({"nonce":name,"peer":addr[0],"peer_port":addr[1]}),flush=True)
                received+=1
    return 0

def client_worker(expected,outer):
    endpoint_guard(expected,outer,"client")
    # Keep the old socket alive; distinct bound sockets for a known live
    # new flow and a never-admitted post-expiry flow (no ephemeral reuse).
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as retained, \
         socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as live, \
         socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as fresh, \
         socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as renewed:
        for sock,port in ((retained,RETAINED_PORT),(live,LIVE_PORT),(fresh,NEW_PORT),(renewed,RENEWED_PORT)):
            sock.bind((old.LAN_PEER,port));sock.settimeout(.8)
        print(json.dumps({"ready":True}),flush=True)
        for command in ("lease-retained","lease-assure","lease-live-udp","lease-renewed","lease-renewed-new","lease-expired-new","lease-expired","reverse-wait","finish"):
            require(sys.stdin.readline(32)==command+"\n","wrong retained socket phase")
            if command=="finish":
                print(json.dumps({"closed":True}),flush=True);return 0
            sock,port=(live,LIVE_PORT) if command=="lease-live-udp" else (fresh,NEW_PORT) if command=="lease-expired-new" else (renewed,RENEWED_PORT) if command=="lease-renewed-new" else (retained,RETAINED_PORT)
            if command!="reverse-wait":sock.sendto(command.encode(),(old.DNS_PEER,53))
            try:raw,peer=sock.recvfrom(128)
            except TimeoutError:
                print(json.dumps({"status":"timeout","nonce":command,"port":port}),flush=True);continue
            require(peer==(old.DNS_PEER,53) and raw==(command+":"+old.WAN_GATE).encode(),"unexpected retained echo")
            print(json.dumps({"status":"echo","nonce":command,"port":port,"peer":old.WAN_GATE}),flush=True)
    return 1

def worker_step(p,command,expected):
    require(p.poll() is None,"retained worker exited")
    p.stdin.write(command+"\n");p.stdin.flush()
    row=json.loads(old.wait_line(p,p.stdout,'"status":',seconds=4))
    require(row==expected,"retained socket result mismatch")
    return row

def worker_echo(p,name):return worker_step(p,name,{"status":"echo","nonce":name,"port":RETAINED_PORT,"peer":old.WAN_GATE})

def fixed_capture(g,worker,server,mode,nat_port):
    # Actual ingress/egress captures, not merely a timeout. The reverse
    # probe sends from the exact live authorized listener socket to the
    # observed NAT-mapped endpoint of the retained flow.
    require(mode in ("reverse","retained","new"),"unexpected lease capture mode")
    reverse=mode=="reverse"
    if reverse:
        a=old.capture(g,TOOLS,"wan0","in","udp",old.WAN_GATE,nat_port,old.DNS_PEER)
        egress=("lan0",old.LAN_PEER,RETAINED_PORT)
        expected_ingress=r"\b192\.0\.2\.53\.53 > 198\.51\.100\.1\."+str(nat_port)+r":"
        name="reverse-wait";client_port=RETAINED_PORT
    else:
        a=old.capture(g,TOOLS,"lan0","in","udp",old.DNS_PEER,53,old.LAN_PEER)
        egress=("wan0",old.DNS_PEER,53)
        client_port=NEW_PORT if mode=="new" else RETAINED_PORT
        expected_ingress=r"\b10\.20\.0\.2\."+str(client_port)+r" > 192\.0\.2\.53\.53:"
        name="lease-expired-new" if mode=="new" else "lease-expired"
    b=None
    try:
        device,host,port=egress
        b=old.capture(g,TOOLS,device,"out","udp",host,port)
        if reverse:
            server.stdin.write("reverse\n");server.stdin.flush()
        row=worker_step(worker,name,{"status":"timeout","nonce":name,"port":client_port})
        time.sleep(.08)
    finally:
        ia,ie=old.stop(a);ob,oe=old.stop(b) if b is not None else ("","")
    require(a.returncode==b.returncode==0 and re.search(r"(?m)^1 packet captured$",ie)
            and re.search(r"(?m)^0 packets dropped by kernel$",ie)
            and all(re.search(r"(?m)^"+x+r"$",oe) for x in ("0 packets captured","0 packets received by filter","0 packets dropped by kernel")),
            "lease denied capture status mismatch")
    require(re.search(expected_ingress,ia) and not ob.strip(),"lease packet ingress/zero egress mismatch")
    return {"client":row,"ingress_capture":ia.strip(),"egress_capture":ob.strip(),
            "ingress_capture_status":a.returncode,"egress_capture_status":b.returncode,
            "ingress_capture_summary":ie,"egress_capture_summary":oe}

def retained_ct(g):
    raw=g.run(old.tool_cmd(TOOLS,"conntrack","-L","-o","extended"))
    require(len(raw)<=8192,"retained conntrack dump exceeds bound")
    pat=r"\budp\s+17\s+\d+\s+src=10\.20\.0\.2 dst=192\.0\.2\.53 sport=40000 dport=53\s+src=192\.0\.2\.53 dst=198\.51\.100\.1 sport=53 dport=(\d+)\s+\[ASSURED\]"
    found=[m for row in raw.splitlines() if (m:=re.search(pat,row))]
    require(len(found)==1 and 1<=int(found[0][1])<=65535,"retained assured inverse tuple missing")
    return raw,int(found[0][1])

def run():
    guard()
    outer=old.ns_token()
    outer_fd=os.open("/proc/self/ns/net",os.O_RDONLY|os.O_CLOEXEC)
    require(identity_token(namespace_identity(outer_fd))==outer,"outer namespace identity mismatch")
    r={"status":"failed","scope":"isolated-guest-fixture-only","deployment_ready":False,
       "conntrack_limit_enforced":False,"production_activation":False,"ipv6_activation_attempted":False,
       "fixture_ipv4_activation_attempted":False,"phase":"pinned-synthetic-namespace"}
    ns=[];servers={};lease=None;worker=None;udp=None;log=None;g=None;owned=False;passed=False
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
        r["rules_before"]=read_rules(g)
        r["network_before"]=network(g)
        r["native_before"]=verify_rules(g,outer_fd)
        require(read_rules(g)==r["rules_before"],"native read-only verifier changed rules")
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
        log=Path("/run/lease-server.log").open("x+b")
        udp=w.spawn(["/usr/bin/python3","-B",str(Path(__file__)),"--server",w.token,outer],
                    stdin=subprocess.PIPE,stdout=log,stderr=subprocess.PIPE,text=True)
        deadline=time.monotonic()+5
        while time.monotonic()<deadline and udp.poll() is None:
            with Path("/run/lease-server.log").open("rb") as reader:line=reader.readline(256)
            if line.endswith(b"\n"):
                require(json.loads(line)=={"ready":True},"unexpected lease UDP listener readiness");break
            time.sleep(.02)
        else:raise RuntimeError("lease UDP listener not ready")
        r["udp_listener_control"]=old.client(w,"udp",old.DNS_PEER,53,"ready-lease")
        require(r["udp_listener_control"]["status"]=="echo","UDP listener control failed")
        r["routes"]={
            "tcp":old.route_to(l,old.WAN_PEER,old.LAN_PEER,old.LAN_GATE,"lan-peer"),
            "udp":old.route_to(l,old.DNS_PEER,old.LAN_PEER,old.LAN_GATE,"lan-peer"),
            "wan-lan":old.route_to(w,old.LAN_PEER,old.WAN_PEER,old.WAN_GATE,"wan-peer")}
        r["preactivation_denied"]=old.assert_denied(l,g,TOOLS,"udp",old.DNS_PEER,53,old.LAN_PEER,"lan0","wan0","deny-preactivation")
        r["count_before_activation"]=count(g)
        require(r["count_before_activation"]==0 and old.forwarding_state(g)==["0","0"]
                and globals_(g)==r["global_before"] and old.get_sys(g,old.LOOSE)=="0"
                and read_rules(g)==r["rules_before"] and network(g)==r["network_before"],
                "preactivation probe changed admitted state; refusing activation")
        r["native_immediately_before_activation"]=verify_rules(g,outer_fd)
        r["phase"]="fixture-only-empty-kernel-lease-install"
        fixed_nft(g,GATE_BATCH,True)
        require(old.forwarding_state(g)==["0","0"] and read_rules(g)==r["rules_before"]
                and network(g)==r["network_before"] and count(g)==0,"pre-gate fixture state drift")
        fixed_nft(g,GATE_BATCH)
        r["gate_empty"]=read_rules(g)
        require(validate_gate(r["gate_empty"],r["rules_before"]) is None,"initial lease gate not empty")
        structure=gate_structure(r["gate_empty"])
        r["phase"]="fixture-only-ipv4-forwarding-with-empty-lease"
        r["fixture_ipv4_activation_attempted"]=True
        old.set_sys(g,FWD4,1)
        require(old.forwarding_state(g)==["1","0"],"guest IPv4-only forwarding not confirmed")
        rp=[f"/proc/sys/net/ipv4/conf/{x}/rp_filter" for x in ("all","default","lan0","wan0")]
        for path in rp:old.set_sys(g,path,0)
        r["rp_filter_active"]=[old.get_sys(g,path) for path in rp]
        require(r["rp_filter_active"]==["0"]*4 and old.get_sys(g,old.LOOSE)=="0","strict guest settings drift")
        r["active_forwarding"]=old.forwarding_state(g)
        r["network_active"]=network(g)
        require(r["network_active"]==r["network_before"],"guest topology changed")
        r["routes"]["gateway-udp"]=gw_route(g,old.DNS_PEER,old.LAN_PEER,"lan0","wan0")
        r["routes"]["gateway-wan-lan"]=gw_route(g,old.LAN_PEER,old.DNS_PEER,"wan0","lan0")
        r["empty_gate_denied"]=old.assert_denied(l,g,TOOLS,"udp",old.DNS_PEER,53,old.LAN_PEER,"lan0","wan0","deny-empty-lease")
        require(count(g)==0 and old.forwarding_state(g)==["1","0"]
                and gate_snapshot(g,r["rules_before"],structure)[1] is None,"empty lease denial state drift")
        # Private guest evidence, same topology already bound to native
        # readback. No user data, no policy-changing command.
        with Path("/run/lease-admitted-network.json").open("x") as f:json.dump({"network":r["network_active"],"globals":r["global_before"]},f)
        r["phase"]="one-shot-supervisor-arm"
        r["arm_start_ms"]=millis()
        lease=g.spawn(["/usr/bin/python3","-B",str(Path(__file__)),"--supervisor",g.token,outer],
                      stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        # The whole actual composite AST exceeds the shared readiness
        # helper's 8192B. Read a fixed short arm marker; outer independently
        # obtains the whole actual inventory itself.
        armed=json.loads(old.wait_line(lease,lease.stdout,'"armed":',seconds=15))
        require(armed.get("armed") is True and type(armed.get("observed_ms")) is int,"supervisor arm not confirmed")
        r["supervisor_arm_ms"]=armed["observed_ms"]
        r["gate_armed"],expiry=gate_snapshot(g,r["rules_before"],structure)
        require(expiry is not None and expiry>0 and lease.poll() is None,"actual kernel lease not active")
        r["phase"]="actual-lease-alive-positive-and-original-denial"
        worker=l.spawn(["/usr/bin/python3","-B",str(Path(__file__)),"--client",l.token,outer],
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        require(json.loads(old.wait_line(worker,worker.stdout,'"ready": true'))=={"ready":True},"retained client not ready")
        r["retained_first"]=worker_echo(worker,"lease-retained")
        time.sleep(2.5)
        r["retained_assure"]=worker_echo(worker,"lease-assure")
        r["retained_before"],nat_port=retained_ct(g);r["retained_nat_port"]=nat_port
        r["live_tcp"]=old.client(l,"tcp",old.WAN_PEER,443,"lease-live-tcp",old.LAN_PEER)
        r["live_udp"]=worker_step(worker,"lease-live-udp",{"status":"echo","nonce":"lease-live-udp","port":LIVE_PORT,"peer":old.WAN_GATE})
        require(r["live_tcp"]=={"status":"echo","nonce":"lease-live-tcp","peer":old.WAN_GATE},"active lease actual TCP flow failed")
        r["live_forbidden"]=old.assert_denied(l,g,TOOLS,"tcp",old.WAN_PEER,444,old.LAN_PEER,"lan0","wan0","deny-live-forbidden")
        r["phase"]="explicit-one-use-renewal"
        # Renewal should extend far enough beyond conservative original
        # arm acknowledgment + TTL to observe continuation. Wait until
        # five seconds after acknowledgement, then require real margin.
        wait=max(0,(r["supervisor_arm_ms"]+5000-millis())/1000)
        if wait:time.sleep(wait)
        r["gate_before_renew"],before_expiry=gate_snapshot(g,r["rules_before"],structure)
        require(before_expiry is not None and before_expiry>=MIN_RENEW_REMAINING and lease.poll() is None,
                "initial lease not live with renewal margin")
        r["renewal_request_ms"]=millis()
        renewal_ticket=ticket(g.token,r["renewal_request_ms"])
        lease.stdin.write(renewal_ticket);lease.stdin.flush()
        r["renewal_ack"]=json.loads(old.wait_line(lease,lease.stdout,'"renewed":',seconds=7))
        a=r["renewal_ack"]
        require(a.get("renewed") is True and a.get("sequence")==1 and a.get("issued_ms")==r["renewal_request_ms"],
                "one-use renewal acknowledgment mismatch")
        r["gate_after_renew"],after_expiry=gate_snapshot(g,r["rules_before"],structure)
        require(after_expiry is not None and after_expiry>before_expiry,"actual renewal did not extend remaining time")
        # Let the observed countdown tick first. A silent second refresh
        # would otherwise be hidden by same-second rounding.
        time.sleep(1.2)
        r["gate_before_replay"],pre_replay_expiry=gate_snapshot(g,r["rules_before"],structure)
        require(pre_replay_expiry is not None and 0<pre_replay_expiry<after_expiry,"renewed countdown did not advance")
        lease.stdin.write(renewal_ticket);lease.stdin.flush()
        r["renewal_replay"]=json.loads(old.wait_line(lease,lease.stdout,'"renewal_replay_refused":',seconds=3))
        require(r["renewal_replay"].get("renewal_replay_refused") is True and r["renewal_replay"].get("sequence")==1,
                "replayed authorization not refused")
        r["gate_after_replay"],replay_expiry=gate_snapshot(g,r["rules_before"],structure)
        require(replay_expiry is not None and 0<replay_expiry<=pre_replay_expiry,"replay changed observed remaining lifetime")
        r["phase"]="actual-continuation-past-original-lease-deadline"
        # Upper bound for original arm deadline is its post-commit
        # acknowledgment + TTL. The extra margin is an observation aid,
        # not a claim about realtime scheduling or in-flight packets.
        wait=max(0,(r["supervisor_arm_ms"]+TTL*1000+250-millis())/1000)
        if wait:time.sleep(wait)
        r["continuation_ms"]=millis()
        r["gate_continuation"],expiry=gate_snapshot(g,r["rules_before"],structure)
        require(expiry is not None and expiry>0 and lease.poll() is None
                and old.forwarding_state(g)==["1","0"],"renewed lease not live past original deadline")
        r["retained_renewed"]=worker_echo(worker,"lease-renewed")
        r["new_after_original"]=worker_step(worker,"lease-renewed-new",{"status":"echo","nonce":"lease-renewed-new","port":RENEWED_PORT,"peer":old.WAN_GATE})
        r["retained_after_renewal"],p=retained_ct(g)
        require(p==nat_port,"original retained NAT tuple changed across explicit renewal")
        r["renewed_forbidden"]=old.assert_denied(l,g,TOOLS,"tcp",old.WAN_PEER,444,old.LAN_PEER,"lan0","wan0","deny-renewed-forbidden")
        r["gate_pre_kill"],expiry=gate_snapshot(g,r["rules_before"],structure)
        require(expiry is not None and expiry>0 and lease.poll() is None,"lease expired before supervisor kill")
        r["phase"]="actual-supervisor-sigkill"
        lease.kill();r["supervisor_signal"]=lease.wait(timeout=3)
        r["kill_ms"]=millis()
        require(r["supervisor_signal"]==-signal.SIGKILL,"actual supervisor kill unconfirmed")
        r["gate_post_kill"],expiry=gate_snapshot(g,r["rules_before"],structure)
        require(expiry is not None and expiry>0 and old.forwarding_state(g)==["1","0"],
                "lease must still be live immediately after SIGKILL")
        r["phase"]="kernel-lease-expires-with-forwarding-still-enabled"
        deadline=time.monotonic()+18
        while time.monotonic()<deadline:
            snapshot,expiry=gate_snapshot(g,r["rules_before"],structure)
            if expiry is None:
                r["gate_expired"]=snapshot;r["expired_ms"]=millis();break
            time.sleep(.15)
        else:raise RuntimeError("kernel lease did not expire within observation window")
        r["forwarding_at_expiry"]=old.forwarding_state(g)
        require(r["forwarding_at_expiry"]==["1","0"],"forwarding disabled before kernel-only expiry test")
        r["retained_at_expiry"],p=retained_ct(g)
        require(p==nat_port and not re.search(r"\bsrc=10\.20\.0\.2 dst=192\.0\.2\.53 sport=40001\b",r["retained_at_expiry"]),
                "retained conntrack expired or new flow already exists before probe")
        r["phase"]="actual-post-expiry-new-and-retained-denials"
        r["expired_new"]=fixed_capture(g,worker,udp,"new",nat_port)
        r["expired_retained"]=fixed_capture(g,worker,udp,"retained",nat_port)
        r["expired_reverse"]=fixed_capture(g,worker,udp,"reverse",nat_port)
        r["retained_after"],p=retained_ct(g);require(p==nat_port,"retained old conntrack disappeared")
        r["gate_after_probes"],expiry=gate_snapshot(g,r["rules_before"],structure)
        r["forwarding_after_probes"]=old.forwarding_state(g)
        require(expiry is None and r["forwarding_after_probes"]==["1","0"],"expired gate or forwarding changed during probes")
        worker.stdin.write("finish\n");worker.stdin.flush()
        require(json.loads(old.wait_line(worker,worker.stdout,'"closed": true'))=={"closed":True} and worker.wait(timeout=3)==0,
                "retained worker did not close")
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
                    r["rules_after"]=read_rules(g);r["network_after"]=network(g)
                    r["global_after"]=globals_(g)
                    r["other_forwarding_after"]={"outer":old.forwarding_state(),"lan":old.forwarding_state(l),"wan":old.forwarding_state(w)}
                    require(validate_gate(r["rules_after"],r["rules_before"]) is None
                            and gate_structure(r["rules_after"])==structure and r["network_after"]==r["network_before"]
                            and r["global_after"]==r["global_before"]
                            and r["other_forwarding_after"]==r["other_forwarding_before"],
                            "guest final rule/topology/settings/other forwarding drift")
            except Exception as e:
                passed=False;r["shutdown_error"]=str(e)
        for proc in (worker,lease):
            if proc is not None:
                try:
                    _,err=old.stop(proc)
                    if err:
                        if proc is lease:
                            raw=relay_arm_diagnostic(err)
                            if raw is not None:r["arm_failure_gate_rows"]=exact_json(raw)
                        r["supervisor_or_worker_diagnostic"]=old.safe_diagnostic(err)
                except Exception:passed=False
        if udp is not None:
            try:
                old.stop(udp)
                require(udp.returncode==0,"lease UDP listener did not stop cleanly")
                with Path("/run/lease-server.log").open("rb") as reader:raw=reader.read(8193)
                require(len(raw)<=8192,"lease UDP listener log exceeds bound")
                r["udp_listener_log"]=raw.decode("ascii")
            except Exception as e:passed=False;r["listener_error"]=str(e)
        if log is not None:log.close()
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
        if "supervisor_or_worker_diagnostic" in r:summary["error"]=(str(summary["error"])+"; "+r["supervisor_or_worker_diagnostic"])[:1200]
        for key in ("error","shutdown_error"):
            if isinstance(summary[key],str):summary[key]=old.safe_diagnostic(summary[key])
        print("XEO_VM_TRAFFIC_FAILURE_SUMMARY "+json.dumps(summary,sort_keys=True),file=sys.stderr,flush=True)
        if "arm_failure_gate_rows" in r:
            print(ARM_DIAGNOSTIC+canon(r["arm_failure_gate_rows"]),file=sys.stderr,flush=True)
        if "gate_empty" in r:
            try:print("XEO_VM_LEASE_GATE_DIAGNOSTIC "+diagnostic_gate_rows(r["gate_empty"]),file=sys.stderr,flush=True)
            except Exception:pass
    print(json.dumps(r,sort_keys=True))
    return 0 if r["status"]=="passed" else 1
if __name__=="__main__":
    modes={"--supervisor":supervisor,"--server":server_worker,"--client":client_worker}
    if len(sys.argv)==4 and sys.argv[1] in modes:sys.exit(modes[sys.argv[1]](*sys.argv[2:]))
    require(len(sys.argv)==1,"unexpected fixture arguments")
    sys.exit(run())
