#!/usr/bin/env python3
"""Hosted-only max-64 disconnected guest, using unchanged 0.91 VM runner.

Separate synthetic fixture and independent receipt validation. The shared
runner is configured with fixed paths and hashes before its existing guarded
main; no arbitrary runtime config, source rewriting or new host authority.
"""
import os
import re
from pathlib import Path
import gateway_vm_fixture as vm
from gateway_vm_fixture import require,canonical_json,strict_json,semantic_nft,parse_serial,sha

SCRIPTS=Path(__file__).resolve().parent/"gateway_vm_saturation"
POLICY=SCRIPTS/"policy.xgw"
POLICY_SHA="85b15d94c52c5ed546c02ac71da2172afd6c8d3977e9b26bb62ee64d12f40ae7"
PLAN_SHA="1deded2646e49399cd256d1acbf99ae8721274eafd65ea60a17a2e3a63f541f0"
REFERENCE=vm.REFERENCE
REFERENCE_SHA=vm.REFERENCE_SHA
PORTS=tuple(range(40000,40064))
EXTRA=tuple(range(40064,40068))

def nonce(phase,port):
    return phase+"-"+chr(ord("a")+(port-40000)//26)+chr(ord("a")+(port-40000)%26)

def echo(phase,p):
    return {"status":"echo","nonce":nonce(phase,p),"port":p,"peer":"198.51.100.1"}

def exact_assured(raw):
    # Parse actual extended ctnetlink output independently of the guest
    # checker. Exactly 64 rows, each a full original/reply UDP tuple.
    require(isinstance(raw,str) and len(raw)<=32768,"invalid assured dump size")
    rows=raw.splitlines()
    require(len(rows)==64,"incorrect confirmed row count")
    pairs={}
    for line in rows:
        tokens=line.split()
        require("udp" in tokens and "[ASSURED]" in tokens,"not assured UDP")
        seq=[x for x in tokens if x.startswith(("src=","dst=","sport=","dport="))]
        require(len(seq)==8 and seq[:2]==["src=10.20.0.2","dst=192.0.2.53"]
                and seq[3:7]==["dport=53","src=192.0.2.53","dst=198.51.100.1","sport=53"]
                and seq[2].startswith("sport=") and seq[7].startswith("dport="),
                "incorrect original/reply tuple")
        orig,reply=seq[2][6:],seq[7][6:]
        require(orig.isascii() and reply.isascii() and orig.isdecimal() and reply.isdecimal(),
                "noncanonical actual tuple port")
        orig,reply=int(orig),int(reply)
        require(orig in PORTS and orig not in pairs and 1<=reply<=65535,"duplicate or out-of-range tuple")
        pairs[orig]=reply
    require(set(pairs)==set(PORTS) and len(set(pairs.values()))==64,"incomplete assured inventory")
    return pairs

def drop_stats(raw):
    require(isinstance(raw,str) and len(raw)<=8192 and len(raw.splitlines())==1,
            "invalid single CPU counter evidence")
    counters={}
    for t in raw.split():
        require(re.fullmatch(r"[a-z0-9_]+=[0-9]+",t) is not None,"invalid counter token")
        k,v=t.split("=")
        require(k not in counters,"duplicate counter")
        counters[k]=int(v)
    require(counters.get("cpu")==0 and "drop" in counters and "early_drop" in counters,
            "missing single CPU drop counters")
    return counters

def verify_capture(d,src_port,client):
    require(canonical_json(d["client"])==canonical_json(client)
            and type(d["ingress_capture_status"]) is int and d["ingress_capture_status"]==0
            and type(d["egress_capture_status"]) is int and d["egress_capture_status"]==0,
            "actual denied client/capture status mismatch")
    require(re.search(r"(?m)^1 packet captured$",d["ingress_capture_summary"])
            and re.search(r"(?m)^0 packets dropped by kernel$",d["ingress_capture_summary"])
            and all(re.search(r"(?m)^"+x+r"$",d["egress_capture_summary"]) for x in
                    ("0 packets captured","0 packets received by filter","0 packets dropped by kernel")),
            "actual denied capture summary mismatch")
    pattern=r"\b10\.20\.0\.2\."+src_port+r" > 192\.0\.2\.53\.53:"
    require(re.search(pattern,d["ingress_capture"]) and not d["egress_capture"].strip(),
            "actual denied ingress or zero egress evidence missing")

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
    for key in ("native_before","native_immediately_before_activation","native_active","native_after"):
        require(canonical_json(t[key])==canonical_json(verify_receipt),
                "independent native exact readback evidence mismatch")
    for key in ("rules_before","rules_active","rules_after"):
        require(canonical_json(t[key])==canonical_json(installed["nft"])
                and semantic_nft(t[key])==semantic_nft(strict_json(REFERENCE.read_bytes())),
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

    for field in ("count_after_fill","count_assured","count_after_probes","count_final_active"):
        require(type(t[field]) is int and t[field]==64,"stable saturation count mismatch")
    require(type(t["count_before_activation"]) is int and t["count_before_activation"]==0,
            "initial flow count was not empty")
    require(t["listener_control"]["status"]=="echo" and t["listener_control"]["nonce"]=="ready-saturation",
            "actual local listener control mismatch")
    require(t["route"]["dev"]=="lan-peer" and t["route"]["gateway"]=="10.20.0.1"
            and t["gateway_route"]["dev"]=="wan0","actual saturation route mismatch")
    verify_capture(t["preactivation_denied"],r"[0-9]+",{"status":"timeout","nonce":"deny-preactivation"})
    require(canonical_json(t["fill"])==canonical_json([echo("fill",p) for p in PORTS])
            and canonical_json(t["assure"])==canonical_json([echo("assure",p) for p in PORTS])
            and canonical_json(t["retained"])==canonical_json([echo("retained",PORTS[0])]),
            "actual exact retained/assured echo inventory mismatch")
    before=exact_assured(t["assured_before"])
    require(exact_assured(t["assured_after"])==before==exact_assured(t["assured_final"]),
            "actual old assured inventory changed under bounded pressure")
    require(len(t["probes"])==4,"wrong extra probe inventory")
    first=drop_stats(t["stats_before"]);previous=first
    for p,d in zip(EXTRA,t["probes"]):
        verify_capture(d,str(p),{"status":"timeout","nonce":nonce("probe",p),"port":p})
        current=drop_stats(d["stats_after"])
        require(type(d["count_after"]) is int and d["count_after"]==64
                and current.keys()==previous.keys() and current["drop"]>=previous["drop"]+1
                and current["early_drop"]==previous["early_drop"],"individual probe drop/count evidence mismatch")
        previous=current
    last=drop_stats(t["stats_after"])
    require(last==previous and first.keys()==last.keys() and last["drop"]>=first["drop"]+4
            and last["early_drop"]==first["early_drop"],"missing drop evidence or observed eviction")
    raw=t["listener_log"]
    require(isinstance(raw,str) and len(raw)<=32768,"invalid listener log")
    rows=[strict_json(line) for line in raw.splitlines()]
    require(len(rows)==131 and rows[0]=={"ready":True,"host":"192.0.2.53","port":53,"proto":"udp"},
            "missing exact saturation listener receipt")
    require(rows[1]["nonce"]=="ready-saturation" and rows[1]["peer"]=="192.0.2.53"
            and type(rows[1]["peer_port"]) is int and 1<=rows[1]["peer_port"]<=65535,
            "local listener receipt mismatch")
    expected=[{"nonce":nonce(phase,p),"peer":"198.51.100.1","peer_port":before[p]}
              for phase,ports in (("fill",PORTS),("assure",PORTS),("retained",PORTS[:1])) for p in ports]
    require(canonical_json(rows[2:])==canonical_json(expected),"actual listener observed wrong tuple/nonce, extra or missing packet")
    return {"scope":"isolated-guest-fixture-only","fixture_ipv4_activation_verified":True,
            "requested_global_ceiling":64,"observed_stable_assured_flows":64,
            "observed_over_capacity_probes_denied":4,"observed_drop_counter_delta":last["drop"]-first["drop"],
            "observed_early_drop_counter_delta":last["early_drop"]-first["early_drop"],
            "retained_original_inventory":True,"retained_original_flow_echo":True,
            "preactivation_denial_verified":True,"forwarding_shutdown_confirmed":True,
            "guest_ipv6_forwarding_remained_off":True,"deployment_ready":False,"conntrack_limit_enforced":False}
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
            |{"apply","verify","duplicate.stdout","duplicate.stderr","traffic"},"missing/extra exact guest serial evidence")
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
            and a["observed_global_conntrack_max"]==64 and a["requested_conntrack_max"]==64,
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
    require(configured==(64,prior[1],prior[2])==after,"guest global fixture setting drift")
    require(set(settings)=={"before","installed","duplicate"} and
            all(s==(0,0,0,0,*configured) for s in settings.values()),"guest forwarding/conntrack state changed")
    traffic=strict_json(blocks["traffic"])
    traffic_result=validate_traffic(traffic,installed,a,v,ns,configured)
    return {"status":"passed","guest_boot_id":guest_boot_id,"guest_kernel_release":kernel,
            "guest_initial_loopback_only":True,"guest_pid1_verified":True,"guest_stdin_verified":True,"guest_outer_netns":ns[0],
            "guest_gateway_netns":ns[1],"actual_inactive_apply":a,"actual_readback":v,
            "guest_globals_before":prior,"guest_globals_configured":configured,"guest_globals_after":after,
            "exact_actual_rule_count":len(installed["nft"]["nftables"])-5,
            "actual_guest_ruleset":installed["nft"],"duplicate_refused":True,
            "guest_forwarding_disabled_after_traffic":True,"actual_guest_traffic":traffic,
            "traffic_result":traffic_result,"deployment_ready":False,"conntrack_limit_enforced":False}

def main():
    require(os.environ.get("XEO_GATEWAY_VM_SATURATION_CI")=="1"
            and os.environ.get("GITHUB_REF","").startswith("refs/heads/gateway-saturation-ci/"),
            "separate explicit hosted saturation branch required")
    # This is a fixed test configuration for the unchanged, existing
    # disconnected VM assembly/host isolation path, not a deploy switch.
    vm.SCRIPTS=SCRIPTS
    vm.POLICY=POLICY
    vm.POLICY_SHA=POLICY_SHA
    vm.PLAN_SHA=PLAN_SHA
    vm.validate_guest=validate_guest
    return vm.main()
if __name__=="__main__":
    raise SystemExit(main())
