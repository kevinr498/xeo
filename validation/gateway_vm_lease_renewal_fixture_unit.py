"""Offline renewal contract checks: no guest execution or sockets."""
import copy
import importlib.util
import json
from pathlib import Path
import gateway_vm_fixture as old
import gateway_vm_fixture_unit as baseline
import gateway_vm_lease_fixture as once
import gateway_vm_lease_fixture_unit as prior
import gateway_vm_lease_renewal_fixture as renewal

def refused(fn):
    try:fn()
    except (ValueError,RuntimeError,KeyError,TypeError):return
    raise AssertionError("invalid explicit renewal evidence accepted")

def fake_serial():
    t,render=prior.fake_serial()
    t["gate_armed"]["nftables"][-3]["set"]["elem"][0]["elem"]["expires"]=14
    for key,value in (("gate_before_renew",9),("gate_after_renew",14),("gate_before_replay",13),("gate_after_replay",13),
                      ("gate_continuation",4),("gate_pre_kill",3),("gate_post_kill",3)):
        t[key]=prior.gate_rows(t["rules_before"],True)
        t[key]["nftables"][-3]["set"]["elem"][0]["elem"]["expires"]=value
    t.update(renewal_request_ms=5500,continuation_ms=15450,kill_ms=16000,expired_ms=20550)
    t["renewal_ack"]={"renewed":True,"sequence":1,"issued_ms":5500,"received_ms":5510,
                      "checked_ms":5540,"started_ms":5541,"ack_ms":5550,"remaining_before_check":9,"remaining_before":9,"remaining_after":14}
    t["renewal_replay"]={"renewal_replay_refused":True,"sequence":1,"observed_ms":6780}
    t["retained_renewed"]={"status":"echo","nonce":"lease-renewed","port":40000,"peer":"198.51.100.1"}
    t["new_after_original"]={"status":"echo","nonce":"lease-renewed-new","port":40003,"peer":"198.51.100.1"}
    t["retained_after_renewal"]=t["retained_before"]+"ipv4 2 udp 17 28 src=10.20.0.2 dst=192.0.2.53 sport=40003 dport=53 src=192.0.2.53 dst=198.51.100.1 sport=53 dport=40003 mark=0 use=1\n"
    t["renewed_forbidden"]=copy.deepcopy(t["live_forbidden"])
    t["renewed_forbidden"]["client"]["nonce"]="deny-renewed-forbidden"
    rows=[json.loads(line) for line in t["udp_listener_log"].splitlines()]
    rows[-1:-1]=[{"nonce":"lease-renewed","peer":"198.51.100.1","peer_port":40000},
                  {"nonce":"lease-renewed-new","peer":"198.51.100.1","peer_port":40003}]
    t["udp_listener_log"]="\n".join(map(json.dumps,rows))+"\n"
    return t,render

def main():
    prior.main()
    t,render=fake_serial()
    previous=old.validate_traffic
    try:
        old.validate_traffic=renewal.validate_traffic
        check=lambda data:old.validate_guest(render(data),baseline.HOST_BOOT,baseline.KREL)
        result=check(t)
        assert result["traffic_result"]["explicit_renewal_verified"] is True
        assert result["traffic_result"]["retained_and_new_after_original_deadline"] is True
        assert result["conntrack_limit_enforced"] is False
        for mutation in (
            lambda x:x["renewal_ack"].update(renewed=False),
            lambda x:x["renewal_ack"].update(sequence=True),
            lambda x:x["renewal_ack"].update(sequence=2),
            lambda x:x["renewal_ack"].update(issued_ms=5501),
            lambda x:x["renewal_ack"].update(received_ms=6600),
            lambda x:x["renewal_ack"].update(checked_ms=8600),
            lambda x:x["renewal_ack"].update(remaining_before=4),
            lambda x:x["renewal_ack"].update(remaining_before_check=8),
            lambda x:x["renewal_ack"].update(remaining_after=16),
            lambda x:x["renewal_replay"].update(renewal_replay_refused=False),
            lambda x:x["renewal_replay"].update(sequence=2),
            lambda x:x["gate_after_replay"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=14),
            lambda x:x["gate_before_replay"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=14),
            lambda x:x["gate_after_renew"]["nftables"][-3]["set"]["elem"][0]["elem"].update(expires=9),
            lambda x:x.update(gate_continuation=x["gate_expired"]),
            lambda x:x.update(continuation_ms=15100),
            lambda x:x.update(kill_ms=22000),
            lambda x:x["retained_renewed"].update(status="timeout"),
            lambda x:x["new_after_original"].update(port=40000),
            lambda x:x.update(retained_after_renewal=x["retained_after_renewal"].replace("dport=40000","dport=40001")),
            lambda x:x.update(udp_listener_log=x["udp_listener_log"].replace('"peer_port": 40003','"peer_port": 40002')),
            lambda x:x["renewed_forbidden"].update(egress_capture="packet"),
            lambda x:x["expired_reverse"].update(ingress_capture="wrong"),
            lambda x:x.update(supervisor_signal=-15),
            lambda x:x.update(forwarding_after_probes=["0","0"]),
            lambda x:x.update(forwarding_shutdown_confirmed=False),
            lambda x:x.update(conntrack_limit_enforced=True),
        ):
            bad=copy.deepcopy(t);mutation(bad);refused(lambda:check(bad))
    finally:old.validate_traffic=previous
    spec=importlib.util.spec_from_file_location("guest_renewal",renewal.SCRIPTS/"guest-traffic.py")
    g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
    # Read-only existing boot ID used in exact test fixture ticket. This
    # exercise never runs its supervisor, sockets or nft commands.
    ticket=g.ticket("net:[42]",1000)
    assert g.validate_ticket(ticket,"net:[42]",1000)==1000
    assert g.validate_ticket(ticket,"net:[42]",2000)==1000
    for bad,identity,now in (
        (ticket,"net:[43]",1000),(ticket,"net:[42]",2001),(ticket,"net:[42]",999),
        (ticket.replace("renew-v1","renew-v2"),"net:[42]",1000),
        (ticket.replace(" 1 1000"," 2 1000"),"net:[42]",1000),
        (ticket.replace(" 1 1000"," 1 01000"),"net:[42]",1000),
        (ticket.replace(g.old.POLICY_SHA,"0"*64),"net:[42]",1000),
        (ticket.replace(g.PLAN_SHA,"0"*64),"net:[42]",1000),
        (ticket.rstrip("\n"),"net:[42]",1000),
        (ticket+"x"*256,"net:[42]",1000),
    ):refused(lambda:g.validate_ticket(bad,identity,now))
    assert g.RENEW_BATCH=="delete element inet xeo_fixture_lease live { ipv4 }\ncreate element inet xeo_fixture_lease live { ipv4 timeout 15s }\n"
    for path in ("init.sh","guest-apply.sh"):
        assert (renewal.SCRIPTS/path).read_bytes()==(once.SCRIPTS/path).read_bytes()
    print("Separate explicit-renewal receipt and one-use control tests passed (no traffic or boot)")
if __name__=="__main__":main()
