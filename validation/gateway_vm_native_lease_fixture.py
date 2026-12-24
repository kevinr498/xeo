#!/usr/bin/env python3
"""Hosted-only separate native lease fixture; kill or explicit revoke."""
import os
from pathlib import Path
import re
import gateway_vm_fixture as vm
import gateway_vm_lease_fixture as prior
from gateway_vm_fixture import require,canonical_json,strict_json,semantic_nft
from gateway_vm_lease_fixture import composite,verify_capture,retained,TTL

SCRIPTS=Path(__file__).resolve().parent/"gateway_vm_native_lease"
BASE_BUILD=vm.build_guest
def native_receipt(row,status,identity):
    expected={
        "format":"xeo-gateway-lease-ci-fixture-v1","status":status,"approved_policy_sha256":vm.POLICY_SHA,
        "plan_sha256":vm.PLAN_SHA,"namespace_dev":identity[0],"namespace_ino":identity[1],
        "expires_seconds":row.get("expires_seconds"),"forwarding_enabled":True,"fixture_only":True,
        "deployment_ready":False,"conntrack_limit_enforced":False,"native_forwarding_enable":False,"renewal_attempted":False}
    require(canonical_json(row)==canonical_json(expected),"invalid exact native lease receipt")
    if status=="armed":
        require(type(row["expires_seconds"]) is int and 0<row["expires_seconds"]<=TTL,"native arm not positively live")
    else:require(row["expires_seconds"] is None,"native revoke unexpectedly live")

def remaining(actual):
    rows=[row["set"] for row in actual["nftables"] if "set" in row]
    require(len(rows)==1,"bad singleton remaining inventory")
    return rows[0]["elem"][0]["elem"]["expires"]

def build_guest(work,apt,provision,plan,host,variant):
    # Reuse unchanged restricted signed-package builder and loader. Then
    # add only the separately built fixture executable/variant marker to
    # the private extracted guest root, regenerate deterministic cpio and
    # record its exact content hash.
    kernel,archive,manifest=BASE_BUILD(work,apt,provision,plan,host)
    source=provision.with_name("xeo-gateway-lease-fixture").resolve(strict=True)
    require(source.is_file() and source.parent==provision.parent,"native fixture executable not alongside exact provisioner")
    tools=work/"guest-tools";guest=work/"guest-root"
    loader=vm.locate(tools,"lib/x86_64-linux-gnu/ld-linux-x86-64.so.2","usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2")
    vm.elf_copy(source,guest,"usr/bin/xeo-gateway-lease-fixture",tools,loader,manifest["guest_elf_module_sha256"])
    marker=guest/"xeo-native-lease-variant"
    with marker.open("x") as f:f.write(variant+"\n")
    manifest["guest_elf_module_sha256"]["xeo-native-lease-variant"]=vm.sha(marker)
    manifest["native_fixture_binary_sha256"]=vm.sha(source);manifest["native_fixture_variant"]=variant
    vm.cpio_initramfs(guest,archive);manifest["initramfs_sha256"]=vm.sha(archive)
    return kernel,archive,manifest

def validate_traffic(t,installed,apply_receipt,verify_receipt,ns,configured,variant):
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
    require(variant in ("kill","revoke") and t["variant"]==variant,"wrong separately requested fixture variant")
    identity=t["namespace_identity"]
    require(isinstance(identity,list) and len(identity)==2 and all(type(x) is int and x>0 for x in identity)
            and f"net:[{identity[1]}]"==ns[1],"native fixture namespace identity mismatch")
    structure=composite(t["gate_empty"],installed["nft"],False)
    for k in ("gate_armed","gate_after_contender","gate_before_close"):
        require(composite(t[k],installed["nft"],True)==structure,"fixture gate identity changed while live")
    for k in ("gate_closed","gate_after_probes","rules_after"):
        require(composite(t[k],installed["nft"],False)==structure,"fixture gate identity or closed state changed")
    native_receipt(t["native_arm_receipt"],"armed",identity)
    require(0<remaining(t["gate_before_close"])<=remaining(t["gate_after_contender"])<=remaining(t["gate_armed"])
            <=t["native_arm_receipt"]["expires_seconds"],"unexpected native arm/contender countdown")
    expected_refusals={k:{"exit":1,"reason":reason,"stdout_empty":True} for k,reason in (
        ("wrong_approval","fixture policy approval mismatch"),("namespace_alias","fixture fd aliases"),
        ("same_lease_locked","exclusive namespace lease unavailable"))}
    require(canonical_json(t["native_refusals"])==canonical_json(expected_refusals),"actual native refusal evidence mismatch")
    require(t["forwarding_at_close"]==["1","0"]==t["forwarding_after_probes"],"gate closure probes occurred after forwarding disabled")
    times=[t[x] for x in ("arm_start_ms","supervisor_arm_ms","close_start_ms","closed_ms")]
    require(all(type(x) is int for x in times) and times==sorted(times) and times[0]<times[1]<times[2]<times[3]
            and times[2]-times[1]<TTL*1000 and 0<times[3]-times[2]<=19000,
            "invalid bounded observed native lease chronology")
    if variant=="kill":
        require(type(t["supervisor_signal"]) is int and t["supervisor_signal"]==-9
                and "native_revoke_receipt" not in t and "native_revoke_exit" not in t,
                "actual native supervisor SIGKILL missing")
        require(composite(t["gate_post_kill"],installed["nft"],True)==structure
                and 0<remaining(t["gate_post_kill"])<=remaining(t["gate_before_close"]),
                "native killed supervisor gate was not observed live")
    else:
        require("supervisor_signal" not in t and "gate_post_kill" not in t and type(t["native_revoke_exit"]) is int
                and t["native_revoke_exit"]==0,"actual explicit native revoke exit missing")
        native_receipt(t["native_revoke_receipt"],"revoked",identity)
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
    require(type(nat) is int and retained(t["retained_before"])==nat==retained(t["retained_at_close"])==retained(t["retained_after"]),
            "retained old assured conntrack lost/changed")
    require(not re.search(r"\bsrc=10\.20\.0\.2 dst=192\.0\.2\.53 sport=40001\b",t["retained_at_close"]),
            "post-expiry new flow was already tracked")
    verify_capture(t["closed_new"],r"10\.20\.0\.2\.40001",udp,{"status":"timeout","nonce":"lease-expired-new","port":40001})
    verify_capture(t["closed_retained"],r"10\.20\.0\.2\.40000",udp,{"status":"timeout","nonce":"lease-expired","port":40000})
    verify_capture(t["closed_reverse"],udp,r"198\.51\.100\.1\."+str(nat),{"status":"timeout","nonce":"reverse-wait","port":40000})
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
            "active_lease_original_forbidden_denial":True,"native_arm_verified":True,
            "native_lease_lock_contention_verified":True,"variant":variant,
            "native_supervisor_sigkill_verified":variant=="kill",
            "kernel_lease_expired_with_forwarding_enabled":variant=="kill",
            "native_explicit_revoke_verified":variant=="revoke",
            "closed_new_flow_denied":True,"closed_retained_flow_denied":True,"closed_retained_reply_denied":True,
            "retained_conntrack_verified":True,"forwarding_shutdown_confirmed":True,
            "guest_ipv6_forwarding_remained_off":True,"deployment_ready":False,"conntrack_limit_enforced":False}


def main():
    variant=os.environ.get("XEO_GATEWAY_VM_NATIVE_LEASE_VARIANT")
    require(os.environ.get("XEO_GATEWAY_VM_NATIVE_LEASE_CI")=="1" and variant in ("kill","revoke")
            and os.environ.get("GITHUB_REF","").startswith("refs/heads/gateway-native-lease-ci/"),
            "separate explicit hosted native lease variant required")
    vm.SCRIPTS=SCRIPTS
    vm.build_guest=lambda work,apt,provision,plan,host:build_guest(work,apt,provision,plan,host,variant)
    vm.validate_traffic=lambda t,installed,a,v,ns,configured:validate_traffic(t,installed,a,v,ns,configured,variant)
    vm.failed_guest_diagnostics=prior.failed_guest_diagnostics
    return vm.main()
if __name__=="__main__":
    raise SystemExit(main())
