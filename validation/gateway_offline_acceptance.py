#!/usr/bin/env python3
"""Independent offline gateway CLI admission/artifact tests, no kernel actions."""
import argparse, pathlib, tempfile, subprocess, json, hashlib, ipaddress, random, os, stat
if not __debug__: raise SystemExit("assertions required")
p=argparse.ArgumentParser();p.add_argument("--compiler",type=pathlib.Path,required=True);p.add_argument("--report",type=pathlib.Path,required=True);a=p.parse_args();exe=a.compiler.resolve();cases=[]
def record(n,b):
    assert b,n
    cases.append({"test":n,"passed":True})
sha=lambda b:hashlib.sha256(b).hexdigest()
def policy(rows, lan="10.20.0.0/24", ingress="lan0",egress="wan0",maxct=4096):
    return ("xeo-gateway-v1\ningress "+ingress+"\negress "+egress+"\nlan "+lan+"\nnat masquerade\nconntrack-max "+str(maxct)+"\n"+"".join(f"allow {p} {c} {lo}-{hi}\n" for p,c,lo,hi in rows)).encode()
def call(cmd):return subprocess.run([str(exe),"gateway",*map(str,cmd)],capture_output=True,timeout=10)
# The planner must not change the host or create network activity in this test.
fwd=pathlib.Path("/proc/sys/net/ipv4/ip_forward").read_bytes()
with tempfile.TemporaryDirectory(prefix="xeo-offline-gateway-") as d0:
 d=pathlib.Path(d0);src=d/"src.xgw";out=d/"plan"
 fixture=[("tcp","198.51.100.0/24",443,443),("udp","192.0.2.53/32",53,53)]
 sample=policy(fixture)
 def check(n,b,valid):
    src.write_bytes(b);q=call(["check",src]);record(n,(q.returncode==0)==valid)
 def plan(n,b):
    src.write_bytes(b);target=d/n;q=call(["plan",src,"--output",target]);assert q.returncode==0,(n,q.stderr.decode(errors="replace"));record(n+"-complete-files",{f.name for f in target.iterdir()}=={"canonical.policy","rules.nft","plan.json"})
    cp=(target/"canonical.policy").read_bytes();nf=(target/"rules.nft").read_bytes();rr=(target/"plan.json").read_bytes();j=json.loads(rr)
    record(n+"-digests",j["source_sha256"]==sha(b) and j["canonical_policy_sha256"]==sha(cp) and j["nft_rules_sha256"]==sha(nf))
    ending=b',\n  "plan_sha256": "'+j["plan_sha256"].encode()+b'"\n}\n'
    record(n+"-plan-hash",rr.endswith(ending) and sha(rr[:-len(ending)]+b"\n}\n")==j["plan_sha256"])
    record(n+"-offline-flags",j["format"]=="xeo-gateway-offline-plan-v1" and j["compiler_version"]=="0.88.0" and j["nat"]=="ipv4-masquerade-only" and j["ipv6_forward"]=="deny" and j["forward_default"]=="drop" and all(j[k] is False for k in ("kernel_validated","kernel_applied","host_network_modified","conntrack_limit_enforced")))
    record(n+"-private-files",(target.stat().st_mode&0o777)==0o700 and all((f.stat().st_mode&0o777)==0o600 for f in target.iterdir()))
    return cp,nf,j
 cp,nf,j=plan("sample",sample)
 record("policy-fields",j["ingress"]=="lan0" and j["egress"]=="wan0" and j["lan"]=="10.20.0.0/24" and j["required_conntrack_max"]==4096 and j["allow"]==[{"protocol":"tcp","destination":"198.51.100.0/24","ports":"443-443"},{"protocol":"udp","destination":"192.0.2.53/32","ports":"53-53"}])
 cp2,nf2,j2=plan("reorder",policy(list(reversed(fixture))))
 record("canonical-sort-and-nft-identity",cp==cp2==sample and nf==nf2 and j["source_sha256"]!=j2["source_sha256"])
 lines=nf.decode().splitlines()
 record("exact-batch-tables",lines[2:6]==["create table inet xeo_gateway_filter_v1","create table ip xeo_gateway_nat_v1","create chain inet xeo_gateway_filter_v1 forward { type filter hook forward priority filter; policy drop; }","create chain ip xeo_gateway_nat_v1 postrouting { type nat hook postrouting priority srcnat; policy accept; }"])
 filterp="add rule inet xeo_gateway_filter_v1 forward ";natp="add rule ip xeo_gateway_nat_v1 postrouting "
 expected_denials=["meta nfproto ipv6 drop","ct state { invalid, untracked } drop","ct status dnat drop",'iifname "lan0" ip saddr != 10.20.0.0/24 drop','iifname "lan0" ip saddr 10.20.0.0 drop','iifname "lan0" ip saddr 10.20.0.255 drop','iifname "wan0" ip saddr 10.20.0.0/24 drop','oifname "lan0" ip daddr 10.20.0.0 drop','oifname "lan0" ip daddr 10.20.0.255 drop']
 record("exact-denial-rules",lines[6:15]==[filterp+x for x in expected_denials])
 record("only-scoped-accept-and-nat",len(lines)==15+4*2)
 for i,(proto,dest,l,h) in enumerate(fixture):
    port=str(l);tuple_=f"ct original ip saddr 10.20.0.0/24 ct original ip daddr {dest} ct original protocol {proto} ct original proto-dst {port}"
    f=f'iifname "lan0" oifname "wan0" ip saddr 10.20.0.0/24 ip daddr {dest} {proto} dport {port} ct direction original {tuple_}'
    rev=f'iifname "wan0" oifname "lan0" ip saddr {dest} ip daddr 10.20.0.0/24 {proto} sport {port} ct direction reply {tuple_}'
    syn=" tcp flags syn / syn,ack,fin,rst" if proto=="tcp" else ""
    record("exact-rule-%s"%proto,lines[15+4*i:19+4*i]==[filterp+f+" ct state new"+syn+" accept",filterp+f+" ct state established ct status snat accept",filterp+rev+" ct state established ct status snat accept",natp+f+" ct state new"+syn+" masquerade"])
 # Independent ipaddress oracle on deterministic pair overlaps, canonical network/broadcast and range boundaries.
 rng=random.Random(880088)
 for i in range(160):
    prefix=rng.randrange(24,33);start=int(ipaddress.IPv4Address("198.51.100.0"))+rng.randrange(256)
    a1=ipaddress.IPv4Network((start,prefix),strict=False)
    start2=int(ipaddress.IPv4Address("198.51.100.0"))+rng.randrange(256);a2=ipaddress.IPv4Network((start2,rng.randrange(24,33)),strict=False)
    l=rng.randrange(1,500);h=l+rng.randrange(0,100);l2=rng.randrange(1,500);h2=l2+rng.randrange(0,100);p2="tcp" if i%3 else "udp"
    overlap=p2=="tcp" and a1.overlaps(a2) and max(l,l2)<=min(h,h2)
    check("overlap-oracle-%03d"%i,policy([("tcp",str(a1),l,h),(p2,str(a2),l2,h2)]),not overlap)
 for i in range(256):
    b=bytes([i])
    actual=b[:1].decode("latin-1")
    valid=(97<=i<=122 or 48<=i<=57 or i in (45,95))
    check("iface-byte-%03d"%i,sample.replace(b"ingress lan0\n",b"ingress la"+b+b"0\n"),valid)
    # first decimal byte: canonical one-digit port 1..9 only
    check("port-byte-%03d"%i,sample.replace(b"443-443",b+b"-9",1),49<=i<=57)
 bad=[sample.rstrip(b"\n"),sample.replace(b"\n",b"\r\n"),sample+b"\n",sample.replace(b"allow tcp",b"allow  tcp"),sample.replace(b"allow tcp",b"allow\ttcp"),sample+b"# comment\n",sample.replace(b"nat masquerade",b"nat dnat"),sample.replace(b"lan 10.20.0.0/24",b"lan 10.20.0.1/24"),sample.replace(b"ingress lan0",b"ingress wan0"),sample.replace(b"ingress lan0",b"ingress lo"),sample.replace(b"ingress lan0",b' ingress "wan0";flush ruleset'),sample.replace(b"conntrack-max 4096",b"conntrack-max 063"),sample+b"allow tcp 198.51.100.0/25 440-450\n",sample.replace(b"198.51.100.0/24",b"10.20.0.0/25")]
 for i,b in enumerate(bad):check("malformed-%02d"%i,b,False)
 for c in ["0.0.0.0/1","127.0.0.0/8","169.254.1.1/32","224.0.0.0/4","255.255.255.255/32","192.0.2.1/24","192.00.2.0/24","2001:db8::/32"]:check("denied-cidr-"+c,policy([("tcp",c,1,1)]),False)
 for lan in ["10.0.0.0/8","10.0.0.0/15","10.20.0.0/31","192.0.2.0/24","172.15.0.0/16"]:check("denied-lan-"+lan,policy(fixture,lan=lan),False)
 for n in [64,65536]:check("ct-allowed-"+str(n),policy(fixture,maxct=n),True)
 for n in [0,63,65537,2**32]:check("ct-denied-"+str(n),policy(fixture,maxct=n),False)
 check("16-rules",policy([("tcp",f"198.51.100.{i}/32",1,1) for i in range(16)]),True)
 check("17-rules",policy([("tcp",f"198.51.100.{i}/32",1,1) for i in range(17)]),False)
 check("zero-rules",policy([]),False)
 src.write_bytes(sample)
 # Artifact path refusal and preservation.
 record("existing-output-not-overwritten",call(["plan",src,"--output",d/"sample"]).returncode!=0 and (d/"sample"/"rules.nft").read_bytes()==nf)
 path=d/"existing-file";path.write_bytes(b"keep");record("existing-file",call(["plan",src,"--output",path]).returncode!=0 and path.read_bytes()==b"keep")
 link=d/"source-link";link.symlink_to(src);record("symlink-source",call(["check",link]).returncode!=0)
 destlink=d/"dest-link";destlink.symlink_to(d/"sample",target_is_directory=True);record("symlink-output",call(["plan",src,"--output",destlink]).returncode!=0 and destlink.is_symlink())
 plink=d/"parent-link";plink.symlink_to(d,target_is_directory=True);record("symlink-parent",call(["plan",src,"--output",plink/"new"]).returncode!=0 and not (d/"new").exists())
 hard=d/"hard";os.link(src,hard);record("hardlink-input",call(["check",src]).returncode!=0);hard.unlink()
 fifo=d/"fifo";os.mkfifo(fifo);record("fifo-refused",call(["check",fifo]).returncode!=0)
 other=d/"open-parent";other.mkdir();other.chmod(0o777);record("writable-parent-denied",call(["plan",src,"--output",other/"new"]).returncode!=0 and not (other/"new").exists())
 big=d/"oversize";big.write_bytes(b"x"*4097);record("oversized-input",call(["check",big]).returncode!=0)
 # Two actual independent contenders must never overwrite each other's outputs.
 race=d/"race";procs=[subprocess.Popen([str(exe),"gateway","plan",str(src),"--output",str(race)],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(2)]
 for x in procs:x.communicate(timeout=10)
 record("no-replace-race-one-winner",sorted(x.returncode==0 for x in procs)==[False,True] and {x.name for x in race.iterdir()}=={"canonical.policy","rules.nft","plan.json"} and (race/"rules.nft").read_bytes()==nf)
 record("no-stage-remnants",not any(x.name.startswith(".xeo-gateway-") for x in d.iterdir()))
record("observable-forwarding-unchanged",pathlib.Path("/proc/sys/net/ipv4/ip_forward").read_bytes()==fwd)
r={"compiler_sha256":sha(exe.read_bytes()),"total":len(cases),"passed":len(cases),"results":cases};a.report.write_text(json.dumps(r,indent=2)+"\n");print(json.dumps({k:v for k,v in r.items() if k!="results"}))
