"""Offline guest receipt/cpio guard tests only; no package or VM invocation."""
import copy
import gzip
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
    for k,val in (("apply",json.dumps(a)),("verify",json.dumps(v)),("duplicate.stdout",""),
                  ("duplicate.stderr","error[GW-003]: nonempty or unknown nftables rule-expression inventory")):
        rows += [f"XEO_VM_BEGIN {k}",val,f"XEO_VM_END {k}"]
    rows += ["XEO_VM_GUEST_GLOBAL_BEFORE 65536 1024 256",
             "XEO_VM_GUEST_GLOBAL_CONFIGURED 4096 1024 256","XEO_VM_GUEST_GLOBAL_AFTER 4096 1024 256",
             "XEO_VM_DUPLICATE_EXIT 1","XEO_VM_DONE"]
    return "\n".join(rows)
def main():
    text=fake_serial()
    validate=lambda value:f.validate_guest(value,HOST_BOOT,KREL)
    assert validate(text)["status"]=="passed"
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
    print("Offline independent guest receipt and rootless initramfs checks passed (no guest/kernel execution)")
if __name__=="__main__":main()
