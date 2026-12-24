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
    print("Gateway CI offline guards and public diagnostic bounds passed (no kernel operations)")
if __name__=="__main__":
    main()
