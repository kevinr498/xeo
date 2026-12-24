#!/usr/bin/env python3
"""Hosted-only disconnected guest single explicit renewal, never deploy."""
import os
import re
from pathlib import Path
import gateway_vm_fixture as vm
import gateway_vm_lease_fixture as prior
from gateway_vm_fixture import require,canonical_json,strict_json,semantic_nft
from gateway_vm_lease_fixture import composite,verify_capture,retained,TTL

SCRIPTS=Path(__file__).resolve().parent/"gateway_vm_lease_renewal"

def remaining(actual):
    # Caller has already independently verified the full live composite,
    # exact single key and positively bounded inherited timeout.
    rows=[row["set"] for row in actual["nftables"] if "set" in row]
    require(len(rows)==1,"unexpected lease set inventory")
    return rows[0]["elem"][0]["elem"]["expires"]

def new_nat_port(raw):
    require(isinstance(raw,str) and len(raw)<=8192,"bad renewed new tuple evidence")
    matched=[]
    for line in raw.splitlines():
        tokens=line.split()
        if "udp" not in tokens:continue
        seq=[v for v in tokens if v.startswith(("src=","dst=","sport=","dport="))]
        if seq[:4]!=["src=10.20.0.2","dst=192.0.2.53","sport=40003","dport=53"]:continue
        require(len(seq)==8 and seq[4:7]==["src=192.0.2.53","dst=198.51.100.1","sport=53"]
                and re.fullmatch(r"dport=[0-9]+",seq[7]) is not None,"wrong renewed new inverse tuple")
        matched.append(int(seq[7][6:]))
    require(len(matched)==1 and 1<=matched[0]<=65535,"missing renewed new tuple")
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
    for k in ("gate_armed","gate_before_renew","gate_after_renew","gate_before_replay","gate_after_replay","gate_continuation","gate_pre_kill","gate_post_kill"):
        require(composite(t[k],installed["nft"],True)==structure,"fixture gate identity changed while live")
    for k in ("gate_expired","gate_after_probes","rules_after"):
        require(composite(t[k],installed["nft"],False)==structure,"fixture gate identity or expired state changed")
    require(t["forwarding_at_expiry"]==["1","0"]==t["forwarding_after_probes"],"expiry probes occurred after forwarding disabled")
    a=t["renewal_ack"];replay=t["renewal_replay"]
    require(set(a)=={"renewed","sequence","issued_ms","received_ms","checked_ms","started_ms","ack_ms","remaining_before_check","remaining_before","remaining_after"}
            and a["renewed"] is True and type(a["sequence"]) is int and a["sequence"]==1
            and set(replay)=={"renewal_replay_refused","sequence","observed_ms"}
            and replay["renewal_replay_refused"] is True and type(replay["sequence"]) is int and replay["sequence"]==1,
            "one-use renewal or replay receipt mismatch")
    require(a["issued_ms"]==t["renewal_request_ms"],"renewal authorization timestamp mismatch")
    times=[t["arm_start_ms"],t["supervisor_arm_ms"],t["renewal_request_ms"],a["issued_ms"],
           a["received_ms"],a["checked_ms"],a["started_ms"],a["ack_ms"],replay["observed_ms"],
           t["continuation_ms"],t["kill_ms"],t["expired_ms"]]
    require(all(type(x) is int for x in times) and times==sorted(times)
            and times[0]<times[1]<times[2]<times[9]<times[10]<times[11]
            and 0<=a["received_ms"]-a["issued_ms"]<=1000
            and 0<=a["checked_ms"]-a["issued_ms"]<=3000 and a["checked_ms"]-times[1]<10000
            and 0<=a["ack_ms"]-a["started_ms"]<=3000
            and times[9]>=times[1]+TTL*1000+250 and 0<times[10]-a["ack_ms"]<TTL*1000
            and 0<times[11]-times[10]<=19000,"invalid renewal/deadline observed chronology")
    before=remaining(t["gate_before_renew"]);after=remaining(t["gate_after_renew"])
    replay_remaining=remaining(t["gate_after_replay"])
    require(type(a["remaining_before_check"]) is int and type(a["remaining_before"]) is int and type(a["remaining_after"]) is int
            and 5<=a["remaining_before"]<=a["remaining_before_check"]<=before<=remaining(t["gate_armed"])
            and before<after<=a["remaining_after"]<=TTL
            and 0<remaining(t["gate_continuation"])<=replay_remaining<=remaining(t["gate_before_replay"])<after
            and 0<remaining(t["gate_post_kill"])<=remaining(t["gate_pre_kill"])<=remaining(t["gate_continuation"]),
            "renewal did not extend observed lease or replay changed lifetime")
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
    verify_capture(t["renewed_forbidden"],src,r"198\.51\.100\.10\.444",{"status":"timeout","nonce":"deny-renewed-forbidden"})
    for k,name in (("retained_first","lease-retained"),("retained_assure","lease-assure"),("retained_renewed","lease-renewed")):
        require(canonical_json(t[k])==canonical_json({"status":"echo","nonce":name,"port":40000,"peer":"198.51.100.1"}),
                "retained live lease echo missing")
    require(t["live_tcp"]=={"status":"echo","nonce":"lease-live-tcp","peer":"198.51.100.1"}
            and canonical_json(t["live_udp"])==canonical_json({"status":"echo","nonce":"lease-live-udp","port":40002,"peer":"198.51.100.1"}),
            "active lease echo missing")
    require(canonical_json(t["new_after_original"])==canonical_json({"status":"echo","nonce":"lease-renewed-new","port":40003,"peer":"198.51.100.1"}),
            "fresh permitted echo after original deadline missing")
    nat=t["retained_nat_port"]
    require(type(nat) is int and retained(t["retained_before"])==nat==retained(t["retained_after_renewal"])==retained(t["retained_at_expiry"])==retained(t["retained_after"]),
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
    require(len(rows)==8 and rows[0]=={"ready":True},"unexpected actual UDP log inventory")
    names=["ready-lease","lease-retained","lease-assure","lease-live-udp","lease-renewed","lease-renewed-new"]
    for row,name,peer in zip(rows[1:7],names,("192.0.2.53",)+("198.51.100.1",)*5):
        require(set(row)=={"nonce","peer","peer_port"} and row["nonce"]==name and row["peer"]==peer
                and type(row["peer_port"]) is int and 1<=row["peer_port"]<=65535,"unexpected actual UDP receiver")
    require(rows[2]["peer_port"]==nat==rows[3]["peer_port"]==rows[5]["peer_port"]
            and len({nat,rows[4]["peer_port"],rows[6]["peer_port"]})==3
            and rows[6]["peer_port"]==new_nat_port(t["retained_after_renewal"]) and
            canonical_json(rows[7])==canonical_json({"reverse_sent":True,"peer":"198.51.100.1","peer_port":nat}),
            "reverse probe not sent to actual retained NAT mapping")
    return {"scope":"isolated-guest-fixture-only","fixture_ipv4_activation_verified":True,
            "empty_lease_denial_verified":True,"active_lease_allowed_tcp_udp":True,
            "active_lease_original_forbidden_denial":True,"explicit_renewal_verified":True,
            "replayed_authorization_refused":True,"retained_and_new_after_original_deadline":True,
            "renewed_lease_original_forbidden_denial":True,"supervisor_sigkill_verified":True,
            "kernel_lease_expired_with_forwarding_enabled":True,"expired_new_flow_denied":True,
            "expired_retained_flow_denied":True,"expired_retained_reply_denied":True,
            "retained_conntrack_verified":True,"forwarding_shutdown_confirmed":True,
            "guest_ipv6_forwarding_remained_off":True,"deployment_ready":False,"conntrack_limit_enforced":False}


def main():
    require(os.environ.get("XEO_GATEWAY_VM_RENEWAL_CI")=="1"
            and os.environ.get("GITHUB_REF","").startswith("refs/heads/gateway-lease-renewal-ci/"),
            "separate explicit hosted renewal branch required")
    vm.SCRIPTS=SCRIPTS
    vm.validate_traffic=validate_traffic
    vm.failed_guest_diagnostics=prior.failed_guest_diagnostics
    return vm.main()
if __name__=="__main__":
    raise SystemExit(main())
