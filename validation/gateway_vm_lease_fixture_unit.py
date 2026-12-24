"""Offline one-shot lease receipt and static fixed-command checks."""
import copy
import importlib.util
import json
from pathlib import Path
import gateway_vm_fixture as old
import gateway_vm_fixture_unit as baseline
import gateway_vm_lease_fixture as lease

def refused(fn):
    try:fn()
    except (KeyError,ValueError,RuntimeError,TypeError):return
    raise AssertionError("invalid lease receipt accepted")

def gate_rows(base,active):
    g=lease.GATE
    new=copy.deepcopy(base)
    q={"family":"inet","table":g,"name":"live","handle":2,"type":"nf_proto","flags":["timeout"],"size":1,"timeout":15}
    if active:q["elem"]=[{"elem":{"val":"ipv4","expires":8}}]
    new["nftables"] += [
      {"table":{"family":"inet","name":g,"handle":30}},
      {"set":q},
      {"chain":{"family":"inet","table":g,"name":"gate","handle":3,"type":"filter","hook":"forward","prio":-10,"policy":"drop"}},
      {"rule":{"family":"inet","table":g,"chain":"gate","handle":4,"expr":[{"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":"@live"}},{"accept":None}]}}]
    return new

def fake_serial():
    text=baseline.fake_serial()
    begin="XEO_VM_BEGIN traffic\n";end="\nXEO_VM_END traffic"
    before,rest=text.split(begin,1);raw,after=rest.split(end,1)
    t=json.loads(raw)
    t["listener_controls"]={k:v for k,v in t["listener_controls"].items() if k in ("tcp-allowed","tcp-port-denied")}
    t["listener_logs"]={"tcp-allowed":json.dumps({"nonce":"lease-live-tcp","peer":"198.51.100.1"})+"\n","tcp-port-denied":""}
    t["routes"]={k:v for k,v in t["routes"].items() if k in ("tcp","udp","wan-lan","gateway-udp","gateway-wan-lan")}
    for k in ("native_active","native_after","rules_active","positive","count_after_positive","count_after_denials","conntrack_after_positive"):
        del t[k]
    t["udp_listener_control"]={"status":"echo","nonce":"ready-lease","peer":"192.0.2.53"}
    for k in ("gate_empty","gate_expired","gate_after_probes","rules_after"):t[k]=gate_rows(t["rules_before"],False)
    for k in ("gate_armed","gate_pre_kill","gate_post_kill"):t[k]=gate_rows(t["rules_before"],True)
    t.update(arm_start_ms=100,supervisor_arm_ms=200,kill_ms=5000,expired_ms=15200,
             supervisor_signal=-9,forwarding_at_expiry=["1","0"],forwarding_after_probes=["1","0"],retained_nat_port=40000)
    for k,name in (("retained_first","lease-retained"),("retained_assure","lease-assure")):
        t[k]={"status":"echo","nonce":name,"port":40000,"peer":"198.51.100.1"}
    for k,name in (("live_tcp","lease-live-tcp"),("live_udp","lease-live-udp")):
        t[k]={"status":"echo","nonce":name,"peer":"198.51.100.1"}
    t["live_udp"]["port"]=40002
    t["live_forbidden"]=t["denied"]["tcp-port"]
    t["live_forbidden"]["client"]["nonce"]="deny-live-forbidden"
    del t["denied"]
    for k,name in (("empty_gate_denied","deny-empty-lease"),):
        t[k]=copy.deepcopy(t["preactivation_denied"]);t[k]["client"]["nonce"]=name
    for k,name,packet in (("expired_new","lease-expired-new","10.20.0.2.40001 > 192.0.2.53.53"),
                          ("expired_retained","lease-expired","10.20.0.2.40000 > 192.0.2.53.53"),
                          ("expired_reverse","reverse-wait","192.0.2.53.53 > 198.51.100.1.40000")):
        t[k]=copy.deepcopy(t["preactivation_denied"])
        t[k]["client"]={"status":"timeout","nonce":name,"port":40001 if k=="expired_new" else 40000}
        t[k]["ingress_capture"]="00:00:00 IP "+packet+": synthetic"
    dump="ipv4 2 udp 17 179 src=10.20.0.2 dst=192.0.2.53 sport=40000 dport=53 src=192.0.2.53 dst=198.51.100.1 sport=53 dport=40000 [ASSURED] mark=0 use=1\n"
    for k in ("retained_before","retained_at_expiry","retained_after"):t[k]=dump
    rows=[{"ready":True}]+[{"nonce":name,"peer":peer,"peer_port":port} for name,peer,port in (
        ("ready-lease","192.0.2.53",32123),("lease-retained","198.51.100.1",40000),("lease-assure","198.51.100.1",40000),("lease-live-udp","198.51.100.1",40001))]
    rows.append({"reverse_sent":True,"peer":"198.51.100.1","peer_port":40000})
    t["udp_listener_log"]="\n".join(map(json.dumps,rows))+"\n"
    return t,lambda row:before+begin+json.dumps(row)+end+after

def main():
    baseline.main()
    t,render=fake_serial()
    previous=old.validate_traffic
    try:
        old.validate_traffic=lease.validate_traffic
        check=lambda data:old.validate_guest(render(data),baseline.HOST_BOOT,baseline.KREL)
        result=check(t)
        assert result["traffic_result"]["kernel_lease_expired_with_forwarding_enabled"] is True
        assert result["conntrack_limit_enforced"] is False
        for mutation in (
            lambda x:x.update(supervisor_signal=-15),
            lambda x:x.update(forwarding_at_expiry=["0","0"]),
            lambda x:x.update(forwarding_after_probes=["0","0"]),
            lambda x:x.update(retained_at_expiry=x["retained_at_expiry"]+"src=10.20.0.2 dst=192.0.2.53 sport=40001 dport=53"),
            lambda x:x["expired_new"]["client"].update(port=40000),
            lambda x:x.update(forwarding_shutdown_confirmed=False),
            lambda x:x.update(expired_ms=100000),
            lambda x:x.update(kill_ms=200),
            lambda x:x.update(gate_expired=x["gate_armed"]),
            lambda x:x.update(gate_post_kill=x["gate_empty"]),
            lambda x:x["gate_armed"]["nftables"][-3]["set"].update(size=2),
            lambda x:x["gate_armed"]["nftables"][-3]["set"].update(flags=["timeout","dynamic"]),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(val="ipv6"),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(timeout=16),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(timeout=15),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=16),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=-1),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires="14"),
            lambda x:x["gate_armed"]["nftables"][-3]["set"].update(timeout=16),
            lambda x:x["gate_armed"]["nftables"][-3]["set"].update(type={"typeof":{"meta":{"key":"nfproto"}}}),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=True),
            lambda x:x["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=0),
            lambda x:x["gate_empty"]["nftables"][-3]["set"].update(handle=3),
            lambda x:x["gate_pre_kill"]["nftables"][-2]["chain"].update(prio=10),
            lambda x:x["gate_pre_kill"]["nftables"][-2]["chain"].update(policy="accept"),
            lambda x:x["gate_pre_kill"]["nftables"][-1]["rule"]["expr"][0]["match"].update(op="!="),
            lambda x:x["gate_after_probes"]["nftables"][-1]["rule"].update(handle=40),
            lambda x:x["gate_expired"]["nftables"][-4]["table"].update(flags=["dormant"]),
            lambda x:x["gate_expired"]["nftables"].append({"flowtable":{}}),
            lambda x:x["expired_new"]["client"].update(status="echo"),
            lambda x:x["expired_retained"].update(egress_capture="packet"),
            lambda x:x["expired_reverse"].update(ingress_capture="wrong"),
            lambda x:x.update(retained_after=x["retained_after"].replace("[ASSURED]","")),
            lambda x:x.update(retained_at_expiry=x["retained_at_expiry"].replace("dport=40000","dport=40001")),
            lambda x:x.update(udp_listener_log=x["udp_listener_log"].replace('"reverse_sent": true','"reverse_sent": false')),
            lambda x:x.update(conntrack_limit_enforced=True),
        ):
            altered=copy.deepcopy(t);mutation(altered);refused(lambda:check(altered))
    finally:old.validate_traffic=previous
    spec=importlib.util.spec_from_file_location("guest_lease",lease.SCRIPTS/"guest-traffic.py")
    g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
    assert g.validate_gate(t["gate_empty"],t["rules_before"]) is None
    assert g.validate_gate(t["gate_armed"],t["rules_before"])==8
    # Authentic actual armed gate captured on hosted run 51634855919,
    # job 159602917295. It failed the prior overstrict representation
    # predicate; row evidence is not a prior traffic/expiry pass.
    captured=Path(__file__).parent/"fixtures/gateway-lease-nft-1.0.9-active.json"
    assert old.sha(captured)=="44c47cd0a2f1fb141b05fb88c54903b6db578071d09bdf729a6fdd96ac72dc98"
    authentic=json.loads(captured.read_bytes())
    joined={"nftables":t["rules_before"]["nftables"]+authentic["nftables"]}
    assert g.validate_gate(joined,t["rules_before"])==14
    assert lease.composite(joined,t["rules_before"],True)
    just_present=copy.deepcopy(joined)
    just_present["nftables"][-3]["set"]["elem"][0]["elem"]["expires"]=0
    assert g.validate_gate(just_present,t["rules_before"])==0
    refused(lambda:lease.composite(just_present,t["rules_before"],True))
    refused(lambda:lease.composite(just_present,t["rules_before"],False))
    assert g.GATE_BATCH.count("\n")==4 and g.ARM_BATCH=="create element inet xeo_fixture_lease live { ipv4 timeout 15s }\n"
    refused(lambda:g.exact_json('{"nftables":[],"nftables":[]}'))
    refused(lambda:g.exact_json('{"x":1.5}'))
    bad=copy.deepcopy(t["gate_armed"]);bad["nftables"][-3]["set"]["elem"][0]["elem"]["timeout"]=16
    refused(lambda:g.validate_gate(bad,t["rules_before"]))
    # Diagnostic-only unknown format: captured exact rows are retained,
    # but the actual gate validator must still refuse them.
    unrecognized=copy.deepcopy(t["gate_armed"])
    unrecognized["nftables"][-3]["set"]["elem"][0]["elem"]["timeout"]=15
    refused(lambda:g.validate_gate(unrecognized,t["rules_before"]))
    raw=g.diagnostic_gate_rows(unrecognized)
    assert len(json.loads(raw))==4
    marker=g.ARM_DIAGNOSTIC+raw
    assert g.relay_arm_diagnostic(marker+"\nTraceback: original validation failure")==raw
    assert g.relay_arm_diagnostic(marker+"\n"+marker) is None
    assert g.relay_arm_diagnostic(g.ARM_DIAGNOSTIC+'[{"table":{"name":"host"}}]') is None
    assert g.relay_arm_diagnostic(g.ARM_DIAGNOSTIC+"x"*4097) is None
    diagnostic,_=lease.failed_guest_diagnostics(marker)
    assert diagnostic["synthetic_lease_arm_failure_rows"]==json.loads(raw)
    diagnostic,_=lease.failed_guest_diagnostics(marker+"\n"+marker)
    assert "synthetic_lease_arm_failure_rows" not in diagnostic
    diagnostic,_=lease.failed_guest_diagnostics(g.ARM_DIAGNOSTIC+'[{"table":{"name":"host"}}]')
    assert "synthetic_lease_arm_failure_rows" not in diagnostic
    # The original assembly scripts are literally unchanged copies.
    for path in ("init.sh","guest-apply.sh"):
        assert (lease.SCRIPTS/path).read_bytes()==(old.SCRIPTS/path).read_bytes()
    print("Separate one-shot guest lease receipt and fixed command tests passed (no traffic or boot)")
if __name__=="__main__":main()
