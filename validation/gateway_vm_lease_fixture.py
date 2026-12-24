#!/usr/bin/env python3
"""Hosted-only disconnected guest lease expiration experiment, never deploy."""
import os
import re
from pathlib import Path
import gateway_vm_fixture as vm
from gateway_vm_fixture import require,canonical_json,strict_json,semantic_nft

SCRIPTS=Path(__file__).resolve().parent/"gateway_vm_lease"
GATE="xeo_fixture_lease"
TTL=15
BASE_DIAGNOSTICS=vm.failed_guest_diagnostics

def composite(raw,original,active):
    # Independent host oracle: no unrecognized row or inventory relaxations.
    require(isinstance(raw,dict) and set(raw)=={"nftables"} and isinstance(raw["nftables"],list),
            "bad composite root")
    base=[];gate={}
    for row in raw["nftables"]:
        require(isinstance(row,dict) and len(row)==1,"bad composite row")
        kind,value=next(iter(row.items()))
        require(isinstance(value,dict),"bad composite row object")
        target=value.get("name") if kind=="table" else value.get("table")
        if target!=GATE:
            base.append(row);continue
        require(kind in ("table","chain","rule","set") and kind not in gate,"extra fixture object")
        require(type(value.get("handle")) is int and value["handle"]>0,"invalid gate handle")
        gate[kind]=value
    require(canonical_json({"nftables":base})==canonical_json(original)
            and set(gate)=={"table","chain","rule","set"},"unexpected native or fixture rule inventory")
    require(len({gate[k]["handle"] for k in ("chain","rule","set")})==3,"duplicate gate object handle")
    expected={
      "table":{"family":"inet","name":GATE},
      "chain":{"family":"inet","table":GATE,"name":"gate","type":"filter","hook":"forward","prio":-10,"policy":"drop"},
      "rule":{"family":"inet","table":GATE,"chain":"gate","expr":[
          {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"@live"}},{"accept":None}]}
    }
    for kind,want in expected.items():
        require(canonical_json({k:v for k,v in gate[kind].items() if k!="handle"})==canonical_json(want),
                "unexpected gate verdict/hook")
    val=gate["set"];elem=val.get("elem",[])
    props={k:v for k,v in val.items() if k not in ("handle","type","elem")}
    require(canonical_json(props)==canonical_json({"family":"inet","table":GATE,"name":"live",
            "flags":["timeout"],"timeout":TTL,"size":1}),"unexpected timed singleton set")
    require(val.get("type")=="nf_proto",
            "wrong gate datatype")
    if active:
        require(isinstance(elem,list) and len(elem)==1 and isinstance(elem[0],dict) and set(elem[0])=={"elem"},
                "missing singleton active lease")
        e=elem[0]["elem"]
        # Exact observed representation: inherit the verified 15s set
        # timeout, no independent element override. Arm/live snapshots
        # require positive remaining time; zero is not an empty set.
        require(isinstance(e,dict) and set(e)=={"val","expires"} and e["val"]=="ipv4"
                and type(e["expires"]) is int and 0<e["expires"]<=TTL,
                "unexpected active key/timeout")
    else:require(elem==[],"lease gate is not empty")
    return canonical_json({k:({a:b for a,b in v.items() if a!="elem"} if k=="set" else v) for k,v in gate.items()})

def verify_capture(d,source,destination,client):
    require(canonical_json(d["client"])==canonical_json(client)
            and type(d["ingress_capture_status"]) is int and d["ingress_capture_status"]==0
            and type(d["egress_capture_status"]) is int and d["egress_capture_status"]==0,
            "actual lease denied status mismatch")
    require(re.search(r"(?m)^1 packet captured$",d["ingress_capture_summary"])
            and re.search(r"(?m)^0 packets dropped by kernel$",d["ingress_capture_summary"])
            and all(re.search(r"(?m)^"+x+r"$",d["egress_capture_summary"]) for x in
                ("0 packets captured","0 packets received by filter","0 packets dropped by kernel")),
            "actual lease capture summary mismatch")
    require(re.search(r"\b"+source+r" > "+destination+r":",d["ingress_capture"])
            and not d["egress_capture"].strip(),"lease ingress/zero egress evidence missing")

def retained(raw):
    require(isinstance(raw,str) and len(raw)<=8192,"invalid retained CT evidence")
    matched=[]
    for row in raw.splitlines():
        words=row.split()
        if "udp" not in words or "[ASSURED]" not in words:continue
        seq=[word for word in words if word.startswith(("src=","dst=","sport=","dport="))]
        if seq[:4]!=["src=10.20.0.2","dst=192.0.2.53","sport=40000","dport=53"]:continue
        require(len(seq)==8 and seq[4:7]==["src=192.0.2.53","dst=198.51.100.1","sport=53"] and seq[7].startswith("dport="),
                "retained inverse tuple mismatch")
        n=seq[7][6:];require(n.isascii() and n.isdecimal() and 1<=int(n)<=65535,"bad retained NAT port")
        matched.append(int(n))
    require(len(matched)==1,"missing unique retained assured tuple")
    return matched[0]

def validate_traffic(t,installed,apply_receipt,verify_receipt,ns,configured):
    # Independent host oracle for the exact synthetic fixture, not a generic
    # forwarding proof or independent live kernel state outside the guest.
    require(t["status"]=="passed" and t["phase"]=="guest-forwarding-disabled-verified"
            and t["scope"]=="isolated-guest-fixture-only"
            and t["fixture_ipv4_activation_attempted"] is True
            and t["forwarding_shutdown_confirmed"] is True,
            "guest traffic or verified shutdown missing")
    for field in ("deployment_ready","conntrack_limit_enforced","production_activation","ipv6_activation_attempted"):
        require(t[field] is False,"guest traffic overclaimed authority")
    require(t["active_forwarding"]==["1","0"] and t["forwarding_after"]==["0","0"]
            and t["rp_filter_active"]==["0"]*4,"guest IPv4-only activation/shutdown evidence mismatch")
    guest_ns=t["guest_namespaces"]
    require(set(guest_ns)=={"outer","gateway","lan","wan"} and guest_ns["outer"]==ns[0]
            and guest_ns["gateway"]==ns[1] and len(set(guest_ns.values()))==4
            and all(re.fullmatch(r"net:\[[0-9]+\]",x) for x in guest_ns.values()),
            "synthetic LAN/WAN namespace identity evidence mismatch")
    require(canonical_json(t["prior_apply_receipt"])==canonical_json(apply_receipt),
            "guest traffic not bound to actual native inactive install")
    for key in ("native_before","native_immediately_before_activation"):
        require(canonical_json(t[key])==canonical_json(verify_receipt),
                "independent native exact readback evidence mismatch")
    for key in ("rules_before",):
        require(canonical_json(t[key])==canonical_json(installed["nft"])
                and semantic_nft(t[key])==semantic_nft(strict_json(vm.REFERENCE.read_bytes())),
                "guest traffic rules differ from admitted native installed AST")
    expected_network={k:v for k,v in installed.items() if k!="nft"}
    for key in ("network_before","network_active","network_after"):
        require(canonical_json(t[key])==canonical_json(expected_network),"guest topology changed during activation")
    others={"outer":["0","0"],"lan":["0","0"],"wan":["0","0"]}
    require(t["other_forwarding_before"]==others==t["other_forwarding_after"],
            "other guest namespaces forwarding changed")
    global_values=dict(zip(("nf_conntrack_max","nf_conntrack_buckets","nf_conntrack_expect_max"),configured))
    for key in ("global_before","global_active","global_after"):
        require(canonical_json(t[key])==canonical_json(global_values),"guest global settings changed")

    require(type(t["count_before_activation"]) is int and t["count_before_activation"]==0,
            "prior flow state not empty")
    structure=composite(t["gate_empty"],installed["nft"],False)
    for k in ("gate_armed","gate_pre_kill","gate_post_kill"):
        require(composite(t[k],installed["nft"],True)==structure,"fixture gate identity changed while live")
    for k in ("gate_expired","gate_after_probes","rules_after"):
        require(composite(t[k],installed["nft"],False)==structure,"fixture gate identity or expired state changed")
    require(t["forwarding_at_expiry"]==["1","0"]==t["forwarding_after_probes"],"expiry probes occurred after forwarding disabled")
    times=[t[x] for x in ("arm_start_ms","supervisor_arm_ms","kill_ms","expired_ms")]
    require(all(type(x) is int for x in times) and times==sorted(times) and times[0]<times[1]<times[2]<times[3]
            and times[2]-times[1]<TTL*1000 and 0<times[3]-times[2]<=19000,
            "invalid bounded observed lease chronology")
    require(type(t["supervisor_signal"]) is int and t["supervisor_signal"]==-9,"actual supervisor SIGKILL missing")
    for name in ("tcp-allowed","tcp-port-denied"):
        require(t["listener_controls"][name]["status"]=="echo" and t["listener_controls"][name]["nonce"]=="ready-"+name,
                "local TCP listener control mismatch")
    require(set(t["listener_controls"])==set(t["listener_logs"])=={"tcp-allowed","tcp-port-denied"},"TCP listener inventory mismatch")
    require(t["udp_listener_control"]["status"]=="echo" and t["udp_listener_control"]["nonce"]=="ready-lease",
            "local UDP listener control mismatch")
    for name in ("tcp","udp"):
        require(t["routes"][name]["dev"]=="lan-peer" and t["routes"][name]["gateway"]=="10.20.0.1",
                "actual lease target route mismatch")
    require(t["routes"]["wan-lan"]["dev"]=="wan-peer" and t["routes"]["wan-lan"]["gateway"]=="198.51.100.1"
            and t["routes"]["gateway-udp"]["dev"]=="wan0" and t["routes"]["gateway-wan-lan"]["dev"]=="lan0","actual reverse route mismatch")
    src=r"10\.20\.0\.2\.[0-9]+"
    udp=r"192\.0\.2\.53\.53"
    for key,name in (("preactivation_denied","deny-preactivation"),("empty_gate_denied","deny-empty-lease")):
        verify_capture(t[key],src,udp,{"status":"timeout","nonce":name})
    verify_capture(t["live_forbidden"],src,r"198\.51\.100\.10\.444",{"status":"timeout","nonce":"deny-live-forbidden"})
    for k,name in (("retained_first","lease-retained"),("retained_assure","lease-assure")):
        require(canonical_json(t[k])==canonical_json({"status":"echo","nonce":name,"port":40000,"peer":"198.51.100.1"}),
                "retained live lease echo missing")
    require(t["live_tcp"]=={"status":"echo","nonce":"lease-live-tcp","peer":"198.51.100.1"}
            and canonical_json(t["live_udp"])==canonical_json({"status":"echo","nonce":"lease-live-udp","port":40002,"peer":"198.51.100.1"}),
            "active lease echo missing")
    nat=t["retained_nat_port"]
    require(type(nat) is int and retained(t["retained_before"])==nat==retained(t["retained_at_expiry"])==retained(t["retained_after"]),
            "retained old assured conntrack lost/changed")
    require(not re.search(r"\bsrc=10\.20\.0\.2 dst=192\.0\.2\.53 sport=40001\b",t["retained_at_expiry"]),
            "post-expiry new flow was already tracked")
    verify_capture(t["expired_new"],r"10\.20\.0\.2\.40001",udp,{"status":"timeout","nonce":"lease-expired-new","port":40001})
    verify_capture(t["expired_retained"],r"10\.20\.0\.2\.40000",udp,{"status":"timeout","nonce":"lease-expired","port":40000})
    verify_capture(t["expired_reverse"],udp,r"198\.51\.100\.1\."+str(nat),{"status":"timeout","nonce":"reverse-wait","port":40000})
    tcp_log=[strict_json(line) for line in t["listener_logs"]["tcp-allowed"].splitlines()]
    require({"nonce":"lease-live-tcp","peer":"198.51.100.1"} in tcp_log and
            all("deny-" not in row for row in t["listener_logs"].values()),"actual TCP listener log mismatch")
    raw=t["udp_listener_log"]
    require(isinstance(raw,str) and len(raw)<=8192,"bad UDP listener log size")
    rows=[strict_json(line) for line in raw.splitlines()]
    require(len(rows)==6 and rows[0]=={"ready":True},"unexpected actual UDP log inventory")
    names=["ready-lease","lease-retained","lease-assure","lease-live-udp"]
    for row,name,peer in zip(rows[1:5],names,("192.0.2.53","198.51.100.1","198.51.100.1","198.51.100.1")):
        require(set(row)=={"nonce","peer","peer_port"} and row["nonce"]==name and row["peer"]==peer
                and type(row["peer_port"]) is int and 1<=row["peer_port"]<=65535,"unexpected actual UDP receiver")
    require(rows[2]["peer_port"]==nat==rows[3]["peer_port"] and
            canonical_json(rows[5])==canonical_json({"reverse_sent":True,"peer":"198.51.100.1","peer_port":nat}),
            "reverse probe not sent to actual retained NAT mapping")
    return {"scope":"isolated-guest-fixture-only","fixture_ipv4_activation_verified":True,
            "empty_lease_denial_verified":True,"active_lease_allowed_tcp_udp":True,
            "active_lease_original_forbidden_denial":True,"supervisor_sigkill_verified":True,
            "kernel_lease_expired_with_forwarding_enabled":True,"expired_new_flow_denied":True,
            "expired_retained_flow_denied":True,"expired_retained_reply_denied":True,
            "retained_conntrack_verified":True,"forwarding_shutdown_confirmed":True,
            "guest_ipv6_forwarding_remained_off":True,"deployment_ready":False,"conntrack_limit_enforced":False}

def failed_guest_diagnostics(text):
    summary,rows=BASE_DIAGNOSTICS(text)
    for marker,key in (("XEO_VM_LEASE_GATE_DIAGNOSTIC ","synthetic_lease_gate_rows"),
                       ("XEO_VM_LEASE_ARM_DIAGNOSTIC ","synthetic_lease_arm_failure_rows")):
        matched=[line[len(marker):] for line in text.replace("\r","").splitlines()
                 if line.startswith(marker) and len(line)<=len(marker)+4096]
        if len(matched)!=1:continue
        try:
            value=strict_json(matched[0])
            require(isinstance(value,list) and len(value)<=4,"bad synthetic diagnostic inventory")
            for row in value:
                require(isinstance(row,dict) and len(row)==1,"bad synthetic diagnostic row")
                kind,v=next(iter(row.items()))
                require(kind in ("table","set","chain","rule") and isinstance(v,dict)
                        and v.get("family")=="inet" and (v.get("name") if kind=="table" else v.get("table"))==GATE,
                        "foreign synthetic diagnostic row")
            summary[key]=value
        except (ValueError,RuntimeError,TypeError):pass
    return summary,rows

def main():
    require(os.environ.get("XEO_GATEWAY_VM_LEASE_CI")=="1"
            and os.environ.get("GITHUB_REF","").startswith("refs/heads/gateway-lease-ci/"),
            "separate explicit hosted lease branch required")
    vm.SCRIPTS=SCRIPTS
    vm.validate_traffic=validate_traffic
    vm.failed_guest_diagnostics=failed_guest_diagnostics
    return vm.main()
if __name__=="__main__":
    raise SystemExit(main())
