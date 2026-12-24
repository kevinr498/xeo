"""Offline guest receipt/cpio guard tests only; no package or VM invocation."""
import copy
import gzip
import importlib.util
import os
import subprocess
import sys
from unittest.mock import patch
import json
from pathlib import Path
import tempfile
import gateway_vm_fixture as f
HOST_BOOT="11111111-1111-1111-1111-111111111111"
GUEST_BOOT="22222222-2222-2222-2222-222222222222"
KREL="6.8.0-synthetic-generic"

def refused(fn):
    try: fn()
    except (ValueError,RuntimeError,KeyError,TypeError):return
    raise AssertionError("unsafe or malformed guest evidence accepted")

def fake_traffic(actual,a,v):
    # Explicit synthetic unit-only traffic shape, never a real pass receipt.
    ready=("tcp-allowed","udp-allowed","tcp-port-denied","udp-port-denied","peer-denied","unsolicited-denied")
    controls={k:{"status":"echo","nonce":"ready-"+k,"peer":"local"} for k in ready}
    logs={k:json.dumps({"nonce":"ready-"+k,"peer":"local"})+"\n" for k in ready}
    for proto in ("tcp","udp"):
        logs[proto+"-allowed"]+=json.dumps({"nonce":"forward-"+proto,"peer":"198.51.100.1"})+"\n"
    expected={"preactivation":("10.20.0.2","192.0.2.53",53),
        "tcp-port":("10.20.0.2","198.51.100.10",444),
        "udp-port":("10.20.0.2","192.0.2.53",54),
        "peer":("10.20.0.2","203.0.113.10",443),
        "unsolicited":("198.51.100.10","10.20.0.2",5555),
        "spoof-lan":("10.99.0.2","198.51.100.10",443),
        "spoof-wan":("10.20.0.99","10.20.0.2",5555)}
    denials={}
    for k,(src,dst,port) in expected.items():
        denials[k]={"client":{"status":"timeout","nonce":"deny-"+k},
            "ingress_capture":f"00:00:00 IP {src}.50000 > {dst}.{port}: synthetic",
            "egress_capture":"","ingress_capture_status":0,"egress_capture_status":0,
            "ingress_capture_summary":"1 packet captured\n0 packets dropped by kernel",
            "egress_capture_summary":"0 packets captured\n0 packets received by filter\n0 packets dropped by kernel"}
    network={k:[] for k in ("links","addr4","addr6","route4","route6","rule4","rule6")}
    others={k:["0","0"] for k in ("outer","lan","wan")}
    glob={"nf_conntrack_max":4096,"nf_conntrack_buckets":1024,"nf_conntrack_expect_max":256}
    routes={k:{"dev":"lan-peer","gateway":"10.20.0.1"} for k in ("tcp","udp","forbidden-peer","spoof-lan")}
    routes.update({k:{"dev":"wan-peer","gateway":"198.51.100.1"} for k in ("wan-lan","spoof-wan")})
    routes.update({k:{"dev":"wan0"} for k in ("gateway-tcp","gateway-udp","gateway-peer")})
    routes["gateway-wan-lan"]={"dev":"lan0"}
    t={"status":"passed","phase":"guest-forwarding-disabled-verified","scope":"isolated-guest-fixture-only",
       "fixture_ipv4_activation_attempted":True,"forwarding_shutdown_confirmed":True,
       "deployment_ready":False,"conntrack_limit_enforced":False,"production_activation":False,"ipv6_activation_attempted":False,
       "active_forwarding":["1","0"],"forwarding_after":["0","0"],"rp_filter_active":["0"]*4,
       "guest_namespaces":{"outer":"net:[41]","gateway":"net:[42]","lan":"net:[43]","wan":"net:[44]"},
       "prior_apply_receipt":a,"count_before_activation":0,"count_after_positive":2,"count_after_denials":2,
       "listener_controls":controls,"listener_logs":logs,"preactivation_denied":denials.pop("preactivation"),
       "denied":denials,"positive":{p:{"status":"echo","nonce":"forward-"+p,"peer":"198.51.100.1"} for p in ("tcp","udp")},
       "conntrack_after_positive":"tcp 6 src=10.20.0.2 dst=198.51.100.10 sport=50001 dport=443 src=198.51.100.10 dst=198.51.100.1 sport=443 dport=50001\n"
        "udp 17 src=10.20.0.2 dst=192.0.2.53 sport=50002 dport=53 src=192.0.2.53 dst=198.51.100.1 sport=53 dport=50002",
       "routes":routes,"other_forwarding_before":others,"other_forwarding_after":others}
    for k in ("native_before","native_immediately_before_activation","native_active","native_after"):t[k]=v
    for k in ("rules_before","rules_active","rules_after"):t[k]=actual
    for k in ("network_before","network_active","network_after"):t[k]=network
    for k in ("global_before","global_active","global_after"):t[k]=glob
    return t
def fake_serial(actual=None):
    # Explicit synthetic unit-only receipt; never stored as real result.
    if actual is None:actual=json.loads(f.REFERENCE.read_bytes())
    before={"nftables":[actual["nftables"][0]]}
    rows=[f"XEO_VM_BOOT {GUEST_BOOT} {KREL} 1 lo marker-verified",
          "XEO_VM_NETNS net:[41] net:[42]",
          "XEO_VM_STDIN proc-self-fd-0 pipe-read-verified"]
    for tag,nft in (("before",before),("installed",actual),("duplicate",actual)):
        for key in ("links","addr4","addr6","route4","route6","rule4","rule6","nft"):
            value=nft if key=="nft" else []
            rows += [f"XEO_VM_BEGIN {tag}.{key}",json.dumps(value),f"XEO_VM_END {tag}.{key}"]
        rows += [f"XEO_VM_SETTINGS {tag} 0 0 0 0 4096 1024 256"]
    a={"status":"installed-inactive","kernel_applied":True,"apply_attempted":True,
       "approved_policy_sha256":f.POLICY_SHA,"plan_sha256":f.PLAN_SHA,
       "observed_global_conntrack_max":4096,"requested_conntrack_max":4096,
       "forwarding_enabled":False,"deployment_ready":False,"conntrack_limit_enforced":False,
       "replacement_attempted":False,"activation_attempted":False}
    v={"status":"rules-match","rules_checked_twice":True,
       "approved_policy_sha256":f.POLICY_SHA,"plan_sha256":f.PLAN_SHA,
       "deployment_ready":False,"forwarding_changed":False}
    for k,val in (("apply",json.dumps(a)),("verify",json.dumps(v)),("traffic",json.dumps(fake_traffic(actual,a,v))),("duplicate.stdout",""),
                  ("duplicate.stderr","error[GW-003]: nonempty or unknown nftables rule-expression inventory")):
        rows += [f"XEO_VM_BEGIN {k}",val,f"XEO_VM_END {k}"]
    rows += ["XEO_VM_GUEST_GLOBAL_BEFORE 65536 1024 256",
             "XEO_VM_GUEST_GLOBAL_CONFIGURED 4096 1024 256","XEO_VM_GUEST_GLOBAL_AFTER 4096 1024 256",
             "XEO_VM_DUPLICATE_EXIT 1","XEO_VM_DONE"]
    return "\n".join(rows)
def namespace_identity_checks():
    spec=importlib.util.spec_from_file_location("guest_traffic",Path(__file__).parent/"gateway_vm/guest-traffic.py")
    g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
    # Real read-only nsfs observations on the current namespace; no namespace
    # creation, setns, network mutation or socket execution on this host.
    actual=g.current_identity()
    assert g.identity_token(actual)==os.readlink("/proc/self/ns/net")
    probe=json.loads(subprocess.check_output([sys.executable,"-c",g.CURRENT_PROBE],text=True))
    assert probe==[*actual,g.identity_token(actual)]
    fd=os.open("/proc/self/ns/pid",os.O_RDONLY)
    try:refused(lambda:g.namespace_identity(fd))
    finally:os.close(fd)
    with tempfile.TemporaryFile() as file:
        try:g.namespace_identity(file.fileno())
        except (OSError,RuntimeError):pass
        else:raise AssertionError("regular file admitted as network namespace")

    # Model a named-bind fd independently of actual creation privileges.
    # Only the entered /proc/self/ns/net canonical token is authoritative.
    outer=(1,41);target=(1,42);token="net:[42]"
    def build(excluded,entered,identity=target):
        with patch.object(g.os,"open",return_value=7),patch.object(g.os,"close"), \
             patch.object(g,"current_identity",return_value=outer), \
             patch.object(g,"namespace_identity",return_value=identity), \
             patch.object(g.old,"ns_token",return_value="net:[41]"), \
             patch.object(g.os,"readlink",return_value="/run/netns/gateway"), \
             patch.object(g.old,"plain",return_value=json.dumps(entered)) as plain:
            n=g.PinnedGuest("gateway","net:[41]",excluded)
            assert n.token==token and n.identity==target
            assert plain.call_args.args[0][1]=="--net=/proc/self/fd/7"
            assert plain.call_args.kwargs["pass_fds"]==(7,)
            with patch.object(g,"namespace_identity",return_value=(2,42)):
                refused(lambda:n.command(["/usr/bin/true"]))
            n.close()
    build({"net:[41]"},[1,42,token])
    refused(lambda:build({"net:[41]",token},[1,42,token]))
    refused(lambda:build({"net:[41]"},[1,42,token],outer))
    refused(lambda:build({"net:[41]"},[2,42,token]))
    refused(lambda:build({"net:[41]"},[1,43,token]))
    refused(lambda:build({"net:[41]"},[1,42,"net:[43]"]))

def main():
    namespace_identity_checks()
    text=fake_serial()
    validate=lambda value:f.validate_guest(value,HOST_BOOT,KREL)
    assert validate(text)["status"]=="passed"
    assert validate(text)["traffic_result"]["allowed_flow_count"]==2
    begin="XEO_VM_BEGIN traffic\n";end="\nXEO_VM_END traffic"
    prefix,rest=text.split(begin,1);raw,suffix=rest.split(end,1)
    t=json.loads(raw)
    def changed(mutator):
        bad=copy.deepcopy(t);mutator(bad)
        return prefix+begin+json.dumps(bad)+end+suffix
    for mutator in (
        lambda x:x.update(forwarding_shutdown_confirmed=False),
        lambda x:x.update(active_forwarding=["1","1"]),
        lambda x:x.update(forwarding_after=["1","0"]),
        lambda x:x.update(fixture_ipv4_activation_attempted=False),
        lambda x:x.update(conntrack_limit_enforced=True),
        lambda x:x["positive"]["tcp"].update(peer="10.20.0.2"),
        lambda x:x["denied"]["peer"]["client"].update(status="echo"),
        lambda x:x["denied"]["spoof-lan"].update(ingress_capture="wrong source"),
        lambda x:x["denied"]["udp-port"].update(egress_capture="unexpected packet"),
        lambda x:x["denied"]["tcp-port"].update(egress_capture_summary="1 packet captured"),
        lambda x:x["denied"]["unsolicited"].update(egress_capture_status=True),
        lambda x:x["listener_logs"].update({"peer-denied":"deny-peer"}),
        lambda x:x.update(conntrack_after_positive="missing tuples"),
        lambda x:x["guest_namespaces"].update(lan="net:[42]"),
        lambda x:x["rules_active"]["nftables"][3]["rule"].update(comment="changed"),
        lambda x:x["network_after"].update(route4=[{"dst":"unexpected"}]),
        lambda x:x["global_after"].update(nf_conntrack_max=8192),
        lambda x:x["routes"]["gateway-peer"].update(dev="lan0"),
        lambda x:x.update(count_before_activation=1),
    ):refused(lambda:validate(changed(mutator)))
    refused(lambda:validate(prefix+suffix))
    for old,new in (
        ("XEO_VM_DONE","XEO_VM_FAILURE fake"),
        (GUEST_BOOT,HOST_BOOT),
        ("1 lo marker-verified","2 lo marker-verified"),
        (KREL,"different-kernel"),
        ("net:[41] net:[42]","net:[41] net:[41]"),
        ("XEO_VM_STDIN proc-self-fd-0 pipe-read-verified","XEO_VM_STDIN wrong-fd pipe-read-verified"),
        ("XEO_VM_STDIN proc-self-fd-0 pipe-read-verified","missing stdin marker"),
        ('"status": "installed-inactive"','"status": "refused-global-ceiling"'),
        ('"kernel_applied": true','"kernel_applied": false'),
        ('"forwarding_enabled": false','"forwarding_enabled": true'),
        ("XEO_VM_SETTINGS duplicate 0 0","XEO_VM_SETTINGS duplicate 1 0"),
        ("XEO_VM_DUPLICATE_EXIT 1","XEO_VM_DUPLICATE_EXIT 0"),
        ("XEO_VM_BEGIN verify","XEO_VM_BEGIN apply"),
        ("XEO_VM_GUEST_GLOBAL_AFTER 4096 1024 256","XEO_VM_GUEST_GLOBAL_AFTER 4096 2048 256"),
        ("XEO_VM_END installed.nft","XEO_VM_END missing"),
    ):
        assert old in text
        refused(lambda:validate(text.replace(old,new,1)))
    # Change real captured AST in both installed/duplicate outputs; host-side
    # independent comparison to immutable actual sample still detects drift.
    refused(lambda:validate(text.replace('"right": "ipv6"','"right": "ipv4"')))
    # Preserve before/after equality while introducing unauthorized rule
    # metadata, nested bool/int coercion, or a duplicate raw JSON key.
    actual=json.loads(f.REFERENCE.read_bytes())
    for kind,field,value in (
        ("rule","comment","not approved"),
        ("rule","index",1),
        ("table","flags",[]),
        ("chain","dev","unexpected"),
        ("chain","prio",False),
        ("rule","handle",True),
        ("metainfo","extra",1),
    ):
        changed=copy.deepcopy(actual)
        row=next(row for row in changed["nftables"] if kind in row)
        row[kind][field]=value
        refused(lambda:validate(fake_serial(changed)))
    refused(lambda:validate(text.replace('"op": "=="','"op": "==", "op": "=="')))
    # Partial actual-failure-shaped evidence is diagnostic only, not
    # successful validation. Receipt and static failure reason are retained
    # even when a much larger nft readback follows.
    sample=json.loads(f.REFERENCE.read_bytes())
    failtext=("XEO_VM_APPLY_FAILURE_EXIT 1\nXEO_VM_BEGIN apply\n"
              '{"status":"apply-unconfirmed-inactive","kernel_applied":null}\nXEO_VM_END apply\n'
              "XEO_VM_BEGIN apply.stderr\nerror[GW-003]: inactive apply stage=installed-readback reason=sample\nXEO_VM_END apply.stderr\n"
              "XEO_VM_BEGIN failed.nft\n"+json.dumps(sample)+"\nXEO_VM_END failed.nft\n"
              "XEO_VM_SETTINGS failed 0 0 0 0 4096 6144 96\n"
              "XEO_VM_FAILURE stage=guest-inactive-apply status=1")
    diagnostic,rows=f.failed_guest_diagnostics(failtext)
    assert "installed-readback" in diagnostic["apply.stderr"]
    assert json.loads(diagnostic["apply"])["kernel_applied"] is None
    assert diagnostic["failed_nft_row_count"]==22 and [json.loads(r) for r in rows]==sample["nftables"]
    refused(lambda:validate(failtext))
    # Synthetic diagnostics are not accepted as a positive apply result;
    # full exact CHECK-only stderr/status and unchanged snapshot are retained.
    sample_text=json.dumps(sample)
    diagnostic_text=failtext.replace("XEO_VM_FAILURE stage=",(
        "XEO_VM_NFT_DIAGNOSTIC_CHECK_EXIT 1\n"
        "XEO_VM_BEGIN diagnostic.nft-check.stderr\n"
        "Error: synthetic precise nft error\nXEO_VM_END diagnostic.nft-check.stderr\n"
        "XEO_VM_BEGIN diagnostic.loaded-modules\nnf_tables 123 1 - Live 0x0\nXEO_VM_END diagnostic.loaded-modules\n"
        "XEO_VM_BEGIN diagnostic.kernel-config\nCONFIG_NF_TABLES=m\nXEO_VM_END diagnostic.kernel-config\n"
        "XEO_VM_BEGIN diagnostic.nft\n"+sample_text+"\nXEO_VM_END diagnostic.nft\n"
        "XEO_VM_SETTINGS diagnostic 0 0 0 0 4096 6144 96\n"
        "XEO_VM_FAILURE stage="))
    for kind in ("links","addr4","addr6","route4","route6","rule4","rule6"):
        for tag in ("failed","diagnostic"):
            diagnostic_text+=f"\nXEO_VM_BEGIN {tag}.{kind}\n[]\nXEO_VM_END {tag}.{kind}"
    d,rows=f.failed_guest_diagnostics(diagnostic_text)
    assert d["diagnostic_check_state_unchanged"] is True
    assert d["diagnostic.nft-check.stderr"]=="Error: synthetic precise nft error"
    assert "XEO_VM_NFT_DIAGNOSTIC_CHECK_EXIT 1" in d["events"]
    assert d["diagnostic.loaded-modules"].startswith("nf_tables")
    assert d["diagnostic.kernel-config"]=="CONFIG_NF_TABLES=m"
    d,_=f.failed_guest_diagnostics(diagnostic_text.replace("XEO_VM_SETTINGS diagnostic 0 0","XEO_VM_SETTINGS diagnostic 1 0"))
    assert d["diagnostic_check_state_unchanged"] is False
    refused(lambda:validate(diagnostic_text))
    # Real Linux filesystem signed-package-layout analogues: absolute
    # usrmerge aliases are guest-root paths, even if their target exists on
    # the runner; legitimate internal ../ is allowed, escape and cycles deny.
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)/"pkg";root.mkdir()
        (root/"usr/bin").mkdir(parents=True)
        (root/"usr/lib/x86_64-linux-gnu").mkdir(parents=True)
        (root/"usr/bin/kmod").write_bytes(b"synthetic-package-kmod")
        (root/"usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2").write_bytes(b"synthetic-loader")
        (root/"bin").symlink_to("/usr/bin")
        (root/"lib").symlink_to("usr/lib")
        (root/"usr/bin/depmod").symlink_to("/bin/kmod")
        (root/"usr/lib/x86_64-linux-gnu/alias").symlink_to("../../bin/kmod")
        assert f.locate(root,"bin/kmod").read_bytes()==b"synthetic-package-kmod"
        assert f.locate(root,"usr/bin/depmod").read_bytes()==b"synthetic-package-kmod"
        assert f.locate(root,"lib/x86_64-linux-gnu/alias").read_bytes()==b"synthetic-package-kmod"
        (root/"runner-only").symlink_to("/etc/passwd")
        refused(lambda:f.locate(root,"runner-only"))
        (root/"bad").symlink_to("../../etc/passwd")
        refused(lambda:f.locate(root,"bad"))
        refused(lambda:f.rebase_package_aliases(root))
        (root/"bad").unlink()
        (root/"bad").symlink_to("/../../etc/passwd")
        refused(lambda:f.locate(root,"bad"))
        (root/"bad").unlink()
        (root/"cycle-a").symlink_to("cycle-b")
        (root/"cycle-b").symlink_to("cycle-a")
        refused(lambda:f.locate(root,"cycle-a"))
        refused(lambda:f.rebase_package_aliases(root))
        (root/"cycle-a").unlink();(root/"cycle-b").unlink()
        # Lexically safe links can escape only after a shallower link is
        # followed; the actual-hop audit rejects such a combined traversal.
        (root/"usr/bin/shallow").symlink_to("../..")
        (root/"usr/bin/combined").symlink_to("shallow/../etc/passwd")
        refused(lambda:f.locate(root,"usr/bin/combined"))
        refused(lambda:f.rebase_package_aliases(root))
        (root/"usr/bin/combined").unlink();(root/"usr/bin/shallow").unlink()
        rebased=f.rebase_package_aliases(root)
        (root/"new-bin").symlink_to("/usr/bin")
        rebased=f.rebase_package_aliases(root)
        assert any(x["path"]=="new-bin" and x["target"]=="/usr/bin" for x in rebased)
        assert (root/"bin/kmod").resolve()==root/"usr/bin/kmod"
        assert f.locate(root,"usr/bin/depmod").read_bytes()==b"synthetic-package-kmod"
        assert not (root/"runner-only").exists()
        refused(lambda:f.locate(root,"runner-only"))
        assert f.library_path(root)==str(root/"usr/lib/x86_64-linux-gnu")
    # Rootless newc test verifies actual archive-only console/null metadata,
    # deterministic bytes and that no host device nodes were created.
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)/"root";root.mkdir();(root/"dev").mkdir()
        (root/"init").write_text("fixture\n")
        a=Path(d)/"a.gz";b=Path(d)/"b.gz"
        f.cpio_initramfs(root,a);f.cpio_initramfs(root,b)
        assert a.read_bytes()==b.read_bytes()
        data=gzip.decompress(a.read_bytes());i=0;seen={}
        while i<len(data):
            assert data[i:i+6]==b"070701"
            vals=[int(data[i+6+j*8:i+14+j*8],16) for j in range(13)]
            i+=110
            name=data[i:i+vals[11]-1].decode();i+=vals[11];i+=(-i)%4
            seen[name]=(vals[1],vals[9],vals[10],data[i:i+vals[6]])
            i+=vals[6];i+=(-i)%4
            if name=="TRAILER!!!":break
        assert seen["dev/console"][:3]==(0o20600,5,1)
        assert seen["dev/null"][:3]==(0o20600,1,3)
        assert seen["init"][3]==b"fixture\n"
        assert not (root/"dev/console").exists() and not (root/"dev/null").exists()
    print("Offline independent guest receipt and rootless initramfs checks passed (no guest boot or network mutation)")
if __name__=="__main__":main()
