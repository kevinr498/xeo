"""Offline receipt and exact fixed-policy checks; never boot or send traffic."""
import copy
import json
from pathlib import Path
import gateway_vm_fixture as old
import gateway_vm_fixture_unit as baseline
import gateway_vm_saturation_fixture as sat

def refused(fn):
    try:fn()
    except (ValueError,RuntimeError,KeyError,TypeError):return
    raise AssertionError("invalid saturation receipt accepted")

def fake_serial():
    # Explicit modeled receipt for rejection/oracle tests only.
    text=baseline.fake_serial().replace(old.POLICY_SHA,sat.POLICY_SHA).replace(old.PLAN_SHA,sat.PLAN_SHA).replace("4096","64")
    begin="XEO_VM_BEGIN traffic\n";end="\nXEO_VM_END traffic"
    before,rest=text.split(begin,1);raw,after=rest.split(end,1)
    t=json.loads(raw)
    for k in ("count_after_positive","count_after_denials","positive","denied","conntrack_after_positive","listener_controls","listener_logs","routes"):
        del t[k]
    t["listener_control"]={"status":"echo","nonce":"ready-saturation","peer":"192.0.2.53"}
    t["route"]={"dev":"lan-peer","gateway":"10.20.0.1"}
    t["gateway_route"]={"dev":"wan0"}
    for k in ("count_after_fill","count_assured","count_after_probes","count_final_active"):t[k]=64
    t["fill"]=[sat.echo("fill",p) for p in sat.PORTS]
    t["assure"]=[sat.echo("assure",p) for p in sat.PORTS]
    t["retained"]=[sat.echo("retained",sat.PORTS[0])]
    dump="\n".join(f"ipv4 2 udp 17 179 src=10.20.0.2 dst=192.0.2.53 sport={p} dport=53 src=192.0.2.53 dst=198.51.100.1 sport=53 dport={p} [ASSURED] mark=0 use=1" for p in sat.PORTS)
    for k in ("assured_before","assured_after","assured_final"):t[k]=dump
    t["stats_before"]="cpu=0 drop=0 early_drop=0 invalid=0\n"
    t["stats_after"]="cpu=0 drop=4 early_drop=0 invalid=0\n"
    t["probes"]=[]
    for p in sat.EXTRA:
        d=copy.deepcopy(t["preactivation_denied"])
        d["client"]={"status":"timeout","nonce":sat.nonce("probe",p),"port":p}
        d["count_after"]=64
        d["stats_after"]=f"cpu=0 drop={p-sat.EXTRA[0]+1} early_drop=0 invalid=0"
        d["ingress_capture"]=f"00:00:00 IP 10.20.0.2.{p} > 192.0.2.53.53: synthetic"
        t["probes"].append(d)
    entries=[{"ready":True,"host":"192.0.2.53","port":53,"proto":"udp"},
             {"nonce":"ready-saturation","peer":"192.0.2.53","peer_port":32123}]
    entries.extend({"nonce":sat.nonce(phase,p),"peer":"198.51.100.1","peer_port":p}
                    for phase,ports in (("fill",sat.PORTS),("assure",sat.PORTS),("retained",sat.PORTS[:1])) for p in ports)
    t["listener_log"]="\n".join(map(json.dumps,entries))+"\n"
    def render(row):return before+begin+json.dumps(row)+end+after
    return t,render

def main():
    # Entire parent suite remains available and unchanged, including
    # actual read-only namespace identity and negative receipt checks.
    baseline.main()
    data,render=fake_serial()
    validate=lambda t:sat.validate_guest(t,baseline.HOST_BOOT,baseline.KREL)
    result=validate(render(data))
    assert result["status"]=="passed"
    assert result["traffic_result"]["observed_stable_assured_flows"]==64
    assert result["traffic_result"]["observed_over_capacity_probes_denied"]==4
    assert result["traffic_result"]["conntrack_limit_enforced"] is False
    for change in (
        lambda x:x.update(count_after_fill=63),
        lambda x:x.update(count_assured=True),
        lambda x:x.update(count_after_probes=65),
        lambda x:x.update(count_final_active=63),
        lambda x:x.update(assured_before=x["assured_before"].replace("[ASSURED]","",1)),
        lambda x:x.update(assured_after=x["assured_after"].replace("sport=40000","sport=40001",1)),
        lambda x:x.update(assured_final=x["assured_final"].replace("dport=40000","dport=49999",1)),
        lambda x:x["probes"][0]["client"].update(status="echo"),
        lambda x:x["probes"][0].update(ingress_capture="wrong"),
        lambda x:x["probes"][1].update(egress_capture="packet escaped"),
        lambda x:x["probes"][1].update(egress_capture_status=True),
        lambda x:x["probes"].pop(),
        lambda x:x["probes"][1].update(count_after=65),
        lambda x:x["probes"][1].update(stats_after="cpu=0 drop=1 early_drop=0 invalid=0"),
        lambda x:x.update(stats_after="cpu=0 drop=3 early_drop=0 invalid=0"),
        lambda x:x.update(stats_after="cpu=0 drop=4 early_drop=1 invalid=0"),
        lambda x:x.update(stats_after="cpu=0 drop=4 drop=4 early_drop=0 invalid=0"),
        lambda x:x["retained"][0].update(status="timeout"),
        lambda x:x["assure"].pop(),
        lambda x:x.update(listener_log=x["listener_log"]+'{"nonce":"probe-cb","peer":"198.51.100.1","peer_port":40064}\n'),
        lambda x:x.update(listener_log=x["listener_log"].replace('"peer_port": 40000','"peer_port": 49999',1)),
        lambda x:x["global_after"].update(nf_conntrack_max=4096),
        lambda x:x.update(forwarding_shutdown_confirmed=False),
        lambda x:x.update(conntrack_limit_enforced=True),
        lambda x:x["guest_namespaces"].update(lan="net:[42]"),
    ):
        bad=copy.deepcopy(data);change(bad);refused(lambda:validate(render(bad)))
    assert sat.sha(sat.POLICY)==sat.POLICY_SHA
    assert sat.POLICY.read_text()==old.POLICY.read_text().replace("conntrack-max 4096","conntrack-max 64")
    print("Separate synthetic saturation receipt and exact policy offline tests passed (no traffic or boot)")
if __name__=="__main__":main()
