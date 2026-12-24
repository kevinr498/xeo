"""Offline-only controls for the CI fixture's exact artifact and sysctl guard.
Does not create namespaces, open network sockets, or invoke the fixture."""
import argparse
import importlib.util
from pathlib import Path
import shutil
import tempfile

spec=importlib.util.spec_from_file_location("gateway_kernel_fixture",Path(__file__).with_name("gateway_kernel_fixture.py"))
fixture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)

def refused(fn):
    try:
        fn()
    except (RuntimeError, ValueError, OSError):
        return
    raise AssertionError("unsafe input accepted")

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--plan",type=Path,required=True)
    a=p.parse_args()
    nft,report=fixture.verify_plan(a.plan)
    assert fixture.sha(nft)==fixture.NFT_SHA and report["kernel_applied"] is False
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)/"copy"
        shutil.copytree(a.plan,dest)
        # Even if a modified nft text is syntactically plausible, the exact
        # known reviewed artifact hash refuses it before any kernel operation.
        (dest/"rules.nft").write_bytes(nft+b"\n")
        refused(lambda:fixture.verify_plan(dest))
    class NeverExecute:
        def run(self,*_args,**_kwargs):
            raise AssertionError("unexpected sysctl command invocation")
    for name in fixture.GLOBAL_NAMES:
        refused(lambda n=name:fixture.set_sys(NeverExecute(),"/proc/sys/net/netfilter/"+n,4096))
    refused(lambda:fixture.set_sys(NeverExecute(),"/proc/sys/kernel/hostname","unsafe"))
    # This run is not a hosted CI privilege path, so refuse at the outer guard.
    refused(lambda:fixture.run_outer(argparse.Namespace(compiler=None,tools=None,evidence=None)))
    # Test inherited enabled forwarding with a disconnected namespace, and
    # prove that link/route contamination is rejected before any write.
    import json
    from unittest.mock import patch
    class StubNamespace:
        host_net,outer="net:[host]","net:[outer]"
        def __init__(self,token,links=None,routes=None):
            self.token=token
            self.links=links if links is not None else [{"ifname":"lo","flags":["LOOPBACK"]}]
            self.routes=routes if routes is not None else []
            self.forwarding=["1","1"]
        def run(self,args,**_kw):
            if args==["/usr/bin/readlink","/proc/self/ns/net"]: return self.token
            if args==[fixture.IP,"-j","link","show"]: return json.dumps(self.links)
            if args in ([fixture.IP,"-4","-j","route","show","table","all"],[fixture.IP,"-6","-j","route","show","table","all"]):
                return json.dumps(self.routes if args[1]=="-4" else [])
            raise AssertionError("unexpected command")
    g,l,w=[StubNamespace("net:["+k+"]") for k in ("g","l","w")]
    writes=[]
    def state(ns=None): return list(ns.forwarding) if ns is not None else ["1","0"]
    def write(ns,path,value):
        assert ns is g and value==0
        writes.append(path)
        ns.forwarding[fixture.FORWARDING.index(path)]=str(value)
    with patch.object(fixture,"forwarding_state",state),patch.object(fixture,"set_sys",write):
        base={"checks":{}}
        fixture.initialize_disconnected_forwarding(g,l,w,base)
        assert writes==list(fixture.FORWARDING)
        assert base["initial_forwarding_inherited"]==["1","1"] and base["initial_forwarding_after"]==["0","0"]
        assert base["initial_sibling_forwarding_after"]==[["1","1"],["1","1"]]
        assert base["initial_outer_forwarding_after"]==["1","0"]
        assert base["checks"]["disconnected_gateway_forwarding_disabled"] is True
        for bad in (StubNamespace("net:[g]",links=[{"ifname":"lo","flags":["LOOPBACK"]},{"ifname":"eth0"}]),
                    StubNamespace("net:[g]",routes=[{"dst":"default","dev":"eth0","gateway":"192.0.2.1"}]),
                    StubNamespace("net:[g]",routes=[{"dst":"192.0.2.1","dev":"lo","type":"local"}]),
                    StubNamespace("net:[host]")):
            writes.clear()
            refused(lambda:fixture.initialize_disconnected_forwarding(bad,l,w,{"checks":{}}))
            assert writes==[]
    nonces=(
        ["ready-"+row[0] for row in fixture.READY_TARGETS]
        +["forward-"+row[0] for row in fixture.POSITIVE_TARGETS]
        +["deny-"+row[0] for row in fixture.DENIED_TARGETS]
    )
    assert len(nonces)==16 and len(set(nonces))==16
    assert all(fixture.fixture_nonce(n)==n for n in nonces)
    for bad in ("ready-ipv6-denied","deny-ipv6","", "Upper-case","has space","a"*41):
        refused(lambda:fixture.fixture_nonce(bad))
    from types import SimpleNamespace
    r=fixture.public_receipt(
        {"status":"failed","phase":"isolated-receipt","isolated_exit":1,"error":"kernel failed",
         "fixture":{"phase":"kernel-syntax-check","error":"nft: bad token at /home/runner/work/xeo/file.nft\npassword=must-not-print\ncontrol\x1b[1m","checks":{"kernel_syntax":True,"bad key":"ignore"}}},
        None,
    )
    assert r["fixture_phase"]=="kernel-syntax-check" and r["isolated_exit"]==1
    assert r["completed_check_names"]==["kernel_syntax"]
    assert "[runner-path]" in r["fixture_error"] and "must-not-print" not in r["fixture_error"] and "\x1b" not in r["fixture_error"]
    r=fixture.public_receipt({"status":"failed","phase":"isolated-launch","error":"bad launcher"},
                             SimpleNamespace(stderr="unshare: Operation not permitted\nAPI_KEY=must-not-print"))
    assert "Operation not permitted" in r["launcher_error_excerpt"] and "must-not-print" not in r["launcher_error_excerpt"]
    assert len(fixture.safe_diagnostic("x"*20000))<=600
    # Pure synthetic structure exercises bounded capture and reconstructable
    # row output without reading any actual rules or opening network devices.
    import contextlib,io
    actual={"nftables":[{"metainfo":{"json_schema_version":1}},
        {"table":{"name":"a"}},{"table":{"name":"b"}},{"chain":{"name":"a"}},{"chain":{"name":"b"}}]
        +[{"rule":{"expr":[{"drop":None}],"handle":i+1}} for i in range(17)]}
    base={"status":"passed","fixture":{"status":"passed","nft_rules_sha256":fixture.NFT_SHA,
        "checks":{"exact_new_tables_and_duplicate_denial":True,"actual_denied_flow_captures":{}},
        "actual_ruleset":actual}}
    out=io.StringIO()
    with contextlib.redirect_stdout(out):fixture.emit_synthetic_ast(base)
    lines=out.getvalue().splitlines()
    assert len(lines)==23
    assert [json.loads(line.split(" ",3)[3]) for line in lines[1:]]==actual["nftables"]
    import copy
    bad=copy.deepcopy(base);bad["fixture"]["actual_ruleset"]["nftables"][1]["table"]["name"]="x"*513
    refused(lambda:fixture.emit_synthetic_ast(bad))
    bad=copy.deepcopy(base);bad["status"]="failed"
    refused(lambda:fixture.emit_synthetic_ast(bad))
    print("Gateway CI offline guards and public diagnostic bounds passed (no kernel operations)")
if __name__=="__main__":
    main()
