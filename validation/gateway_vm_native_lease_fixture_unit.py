"""Offline native fixture receipt tests; no boot, network or tool invocation."""
import copy
import json
from pathlib import Path
import gateway_vm_fixture as old
import gateway_vm_fixture_unit as baseline
import gateway_vm_lease_fixture as once
import gateway_vm_lease_fixture_unit as prior
import gateway_vm_native_lease_fixture as native

def refused(fn):
    try:fn()
    except (KeyError,TypeError,ValueError,RuntimeError):return
    raise AssertionError("invalid native fixture receipt accepted")

def fake_serial(variant):
    t,render=prior.fake_serial()
    t["variant"]=variant;t["namespace_identity"]=[4,42]
    t["native_arm_receipt"]={
        "format":"xeo-gateway-lease-ci-fixture-v1","status":"armed","approved_policy_sha256":old.POLICY_SHA,
        "plan_sha256":old.PLAN_SHA,"namespace_dev":4,"namespace_ino":42,"expires_seconds":14,
        "forwarding_enabled":True,"fixture_only":True,"deployment_ready":False,"conntrack_limit_enforced":False,
        "native_forwarding_enable":False,"renewal_attempted":False}
    t["gate_after_contender"]=copy.deepcopy(t["gate_armed"])
    t["gate_before_close"]=t.pop("gate_pre_kill")
    t["gate_closed"]=t.pop("gate_expired")
    t["close_start_ms"]=t.pop("kill_ms");t["closed_ms"]=t.pop("expired_ms")
    t["forwarding_at_close"]=t.pop("forwarding_at_expiry")
    t["retained_at_close"]=t.pop("retained_at_expiry")
    for name in ("new","retained","reverse"):t["closed_"+name]=t.pop("expired_"+name)
    t["native_refusals"]={k:{"exit":1,"reason":reason,"stdout_empty":True} for k,reason in (
        ("wrong_approval","fixture policy approval mismatch"),("namespace_alias","fixture fd aliases"),
        ("same_lease_locked","exclusive namespace lease unavailable"))}
    if variant=="revoke":
        del t["supervisor_signal"];del t["gate_post_kill"]
        t["native_revoke_receipt"]=dict(t["native_arm_receipt"],status="revoked",expires_seconds=None)
        t["native_revoke_exit"]=0
    return t,render

def main():
    prior.main()
    previous=old.validate_traffic
    try:
        for variant in ("kill","revoke"):
            t,render=fake_serial(variant)
            old.validate_traffic=lambda t,installed,a,v,ns,configured:native.validate_traffic(t,installed,a,v,ns,configured,variant)
            check=lambda data:old.validate_guest(render(data),baseline.HOST_BOOT,baseline.KREL)
            result=check(t)["traffic_result"]
            assert result["native_arm_verified"] and result["native_lease_lock_contention_verified"]
            assert result["native_supervisor_sigkill_verified"]==(variant=="kill")
            assert result["native_explicit_revoke_verified"]==(variant=="revoke")
            for mutation in (
                lambda x:x.update(variant="revoke" if variant=="kill" else "kill"),
                lambda x:x.update(namespace_identity=[4,43]),
                lambda x:x["native_arm_receipt"].update(status="revoked"),
                lambda x:x["native_arm_receipt"].update(expires_seconds=True),
                lambda x:x["native_arm_receipt"].update(expires_seconds=16),
                lambda x:x["native_arm_receipt"].update(namespace_dev=5),
                lambda x:x["native_arm_receipt"].update(native_forwarding_enable=True),
                lambda x:x["native_arm_receipt"].update(renewal_attempted=True),
                lambda x:x["native_refusals"]["same_lease_locked"].update(exit=0),
                lambda x:x["native_refusals"]["namespace_alias"].update(stdout_empty=False),
                lambda x:x.update(gate_after_contender=x["gate_closed"]),
                lambda x:x.update(gate_closed=x["gate_armed"]),
                lambda x:x.update(forwarding_at_close=["0","0"]),
                lambda x:x.update(forwarding_after_probes=["0","0"]),
                lambda x:x.update(forwarding_shutdown_confirmed=False),
                lambda x:x["closed_reverse"].update(ingress_capture="wrong"),
                lambda x:x["closed_retained"].update(egress_capture="packet"),
                lambda x:x.update(retained_at_close=x["retained_at_close"].replace("[ASSURED]","")),
                lambda x:x.update(conntrack_limit_enforced=True),
            ):
                bad=copy.deepcopy(t);mutation(bad);refused(lambda:check(bad))
            if variant=="kill":
                for mutation in (lambda x:x.update(supervisor_signal=-15),lambda x:x.update(gate_post_kill=x["gate_closed"]),
                                 lambda x:x.update(native_revoke_exit=0)):
                    bad=copy.deepcopy(t);mutation(bad);refused(lambda:check(bad))
            else:
                for mutation in (lambda x:x["native_revoke_receipt"].update(status="already-expired"),
                                 lambda x:x["native_revoke_receipt"].update(expires_seconds=1),
                                 lambda x:x.update(native_revoke_exit=1),lambda x:x.update(supervisor_signal=-9)):
                    bad=copy.deepcopy(t);mutation(bad);refused(lambda:check(bad))
    finally:old.validate_traffic=previous
    for path in ("init.sh","guest-apply.sh"):
        assert (native.SCRIPTS/path).read_bytes()==(once.SCRIPTS/path).read_bytes()
    text=(native.SCRIPTS/"guest-traffic.py").read_text()
    assert "create element inet xeo_fixture_lease" not in text and "delete element inet xeo_fixture_lease" not in text
    print("Separate native lease kill/revoke receipt tests passed (no traffic or boot)")
if __name__=="__main__":main()
