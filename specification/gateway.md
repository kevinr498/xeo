# Native systems networking: proposed NAT gateway scope

**0.88 offline policy planner implemented experimentally; gateway provisioning and forwarding remain planned, not implemented.** Ordinary Xeo HTTP listeners terminate a single
application-layer request on an approved loopback port. They are not packet
forwarders, routers, firewalls or NAT gateways. The two-field JSON POST profile
adds no gateway privileges, and no released executable grants this functionality.

A future Xeo systems/gateway profile must be separately named and explicitly
authorized. It must fail closed before forwarding begins when the approved
configuration cannot be installed or verified. The first reference target is
Linux, using audited kernel-native netfilter/nftables for data-plane NAT and
connection tracking, not a user-space raw-packet bypass. Rule provisioning must
be performed by a separately privileged and reviewed provisioner, with only
the minimum required namespace-scoped kernel authority. Ordinary application
executables must never inherit unrestricted raw sockets, netlink, administrative
capabilities, arbitrary command execution, or rights to edit routes/firewalls.

## 0.88: deterministic offline IPv4 outbound masquerade plan

Use the separate host-side planner, not ordinary Xeo source or a runtime
network capability:

```sh
xeo gateway check examples/gateway_ipv4/policy.xgw
xeo gateway plan examples/gateway_ipv4/policy.xgw --output new-plan
```

The policy syntax is a deliberately closed ASCII data grammar with exactly
one space separating tokens, LF ending each line including the last, at most
4096 bytes, and the following required, ordered prefix:

```text
xeo-gateway-v1
ingress lan0
egress wan0
lan 10.20.0.0/24
nat masquerade
conntrack-max 4096
allow tcp 198.51.100.0/24 443-443
allow udp 192.0.2.53/32 53-53
```

There must be 1–16 allow rows; they may appear in any order and are sorted
canonically. Interface names are distinct non-loopback lowercase ASCII
identifiers using 1–15 bytes (first letter, then lowercase letters, digits,
hyphen or underscore). The LAN is a canonical /16–30 IPv4 CIDR fully contained
within one RFC1918 private block. Peer CIDRs use canonical decimal octets,
a /1–32 prefix, and zero host bits; they cannot overlap the LAN or
0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, or 224.0.0.0/3.
This is intentionally not a global-routability classification or authenticated per-host identity. CIDR/port authorization cannot distinguish two clients on the same admitted subnet. RFC5737
documentation ranges are permitted for isolated fixtures, not represented
as live public targets. TCP and UDP only; ports are inclusive canonical
FIRST-LAST in 1–65535. Same-protocol overlapping address and port intervals
are refused, including duplicates. Unknown, empty, duplicated or reordered
required directives, comments, escape syntax, extra tokens, CR, TAB, and
arbitrary nftables input are refused. The conntrack ceiling is 64–65536
entries, a **requested deployment precondition**, not a limit enforced
by the offline tool.

The sealed policy generates an inert, deterministic new-table-only nft
transaction artifact. No `nft` process, network, netlink, forwarding sysctl,
socket, route, namespace or firewall operation is executed by this tool.
The artifact uses an `inet` forward base chain with drop policy, explicit
IPv6/invalid/untracked/DNAT rejection, LAN anti-spoof and LAN network/broadcast
rejection, scoped outbound and exact inverse established reply rules. For
each allow row both the actual packet tuple and original connection tracking
tuple must match the authorized CIDR/port/protocol plus interface direction.
TCP NEW requires SYN with ACK/FIN/RST unset. Established flows require SNAT
status; related traffic is not admitted. IPv4 postrouting masquerade applies
only to the corresponding authorized original NEW packet tuples. No
unconditional masquerade, static SNAT, DNAT, INPUT/OUTPUT host filtering,
arbitrary network protocol, control-plane authority or IPv6 forwarding.
This narrow profile does not admit ICMP including related PMTU traffic;
it is not a production networking solution.

The files `canonical.policy`, `rules.nft`, and `plan.json` are written
into a private staging directory and atomically published into a **new**
output directory (Linux no-replace rename); a concurrent winner, existing
symlink, file or directory is never overwritten. Use a caller-owned parent
that is not group/other writable; symlink path components and parent
traversal are refused. The policy input is a bounded regular singly-linked
file, opened no-follow and checked for snapshot stability. These metadata checks are not an adversarial same-UID snapshot guarantee or a hard I/O deadline; a regular inode can also be a pseudo-file. The artifact
writer assumes a trusted stable filesystem against hostile same-UID
modification; it does not claim crash/power-loss durability. A report
includes raw-source SHA-256, canonical-policy SHA-256 and nft-file SHA-256.
The plan SHA-256 is over the exact deterministic report *before* adding the
final plan_sha256 field (including the closing brace and final LF).
These hashes are review evidence, not signatures or permission to deploy.

A separately privileged provisioner must confirm a dedicated new isolated
namespace, forwarding initially disabled, exact interface identities,
addresses/routes, empty conntrack state and absence of competing rules,
flowtables, NAT mappings and helpers; verify the requested conntrack bound,
strict TCP tracking and bounded state timeout/resource policy. It must
validate kernel syntax, apply the complete reviewed batch atomically,
then check the effective state before enabling forwarding. The 0.88 output
records **kernel_validated=false, kernel_applied=false,
conntrack_limit_enforced=false, host_network_modified=false**. No state
transition, actual NAT, rollback or protection on a host is certified by
an offline plan. No tool currently implements live gateway application.

Grammar and kernel model references: the Netfilter project's
[nftables manual](https://www.netfilter.org/projects/nftables/manpage.html)
(tables/chains, connection tracking expressions, NAT statements, bitmask
syntax) and its [stateful NAT guide](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT)).
These inform generated syntax; actual nft parser/kernel acceptance is a
separate required disposable namespace CI gate. No live kernel validation
was performed for this offline-only milestone.

## Required policy and enforcement

- Deny forwarding by default. Explicitly authorize ingress/egress interface
  identities, CIDRs, protocols, port ranges, directions, and permitted
  forwarding relationships. Validate identities and policy before deployment;
  reject ambiguous interface or overlapping rules rather than silently widen.
- IPv4 SNAT, DNAT and masquerade are distinct explicit policies, including each
  permitted translated address/port and direction. No implicit public binding
  or arbitrary port forwarding. NAT is not an authentication mechanism or a
  substitute for the forwarding filter.
- Specify allowed connection-state transitions, timeouts and resource limits,
  initial versus established/related flow policy, and exhaustion behavior.
  Bound connection tracking and rate/flow admission; reject invalid/spoofed
  source addresses and disallowed routing paths. Prevent cross-namespace or
  cross-tenant traffic unless explicitly granted.
- Stage and validate the complete ruleset and relevant routes. Atomically apply
  the reviewed ruleset using kernel transactions, verify effective state, and
  record immutable policy/configuration hashes and audit outcomes. Authorize
  route changes or NAT-policy changes separately. A failed update must not
  widen access; preserve a previously verified policy or enter a deny state.
  Never claim confirmed application/rollback when the kernel acknowledgment
  is missing or state cannot be verified.
- IPv6 routing/filtering and any IPv6 translation require a separate explicit
  policy, design and test gate; IPv4 NAT must not silently enable IPv6 forwarding.
- No unrestricted packet or route manipulation from ordinary HTTP, database,
  console or heap code, no arbitrary string rules or dynamic command execution,
  no bypass of the existing default-deny capability model.

## Acceptance before experimental admission

Use disposable isolated Linux network namespaces and veth fixtures, with actual
kernel packet forwarding, conntrack and nftables state. Verify only the
approved CIDR/interface/protocol/port path forwards, translated source and
destination packet addresses/ports and return flows are correct, unapproved
flows and spoofed sources fail closed, namespaces remain isolated, IPv6 stays
denied or separately authorized, malformed/conflicting rules are refused,
atomic replacement and failure preserve deny behavior, connection-state and
exhaustion bounds are enforced, and unauthorized application attempts to open
raw sockets, modify routes or rules, or obtain administrative capabilities fail.
Independently reproduce the tests and collect exact rule/config and observed
kernel evidence without production credentials or live customer traffic.

Production readiness, hardware offload, high availability, multi-tenant route
management, scaling, performance and hostile-host guarantees remain separate
future review and deployment decisions. This roadmap does not represent a
working NAT gateway today.

## Independent offline acceptance

A fresh native Linux x86-64 release compiler executed an independent 737-case
black-box CLI harness. The harness checks complete private artifacts and the
exact expected rule rows, source/canonical/rules/report digests, distinct
raw-order/canonical-order identity, 160 independently computed CIDR and port
overlap decisions, every possible byte at a controlled interface and port
position, malformed and prohibited inputs, input/output path denial and
preservation, and an actual two-process atomic no-replace contention test.
The observed host IPv4 forwarding setting was unchanged. This is validation
of the offline generator and its local output contract, not an exhaustive
system-call audit, nft parser validation, or proof of NAT or forwarding.

```sh
python3 validation/gateway_offline_acceptance.py --compiler /path/to/xeo --report gateway-report.json
```

## Separate CI kernel data-plane test (candidate, no deployment)

The optional hosted CI workflow and its isolated fixture script test the
**exact 0.88 rules artifact** in disconnected temporary network namespaces on
an ephemeral GitHub-hosted Linux runner. It is deliberately neither part of
the ordinary `xeo gateway` CLI nor a live privileged provisioner. No
production deployment or actual kernel acceptance should be claimed until
a recorded successful workflow result is available. The workflow uses
read-only repository permission, no production credentials or PR-target
trigger, and downloads/extracts archived userspace tools without installing
or starting network services.

The caller verifies the exact fixture policy and emitted nft hash and the
complete offline receipt before creating a fresh private mount, PID and
network namespace. The privileged inner fixture refuses host namespace
identities, creates only virtual interfaces in a disconnected outer
namespace, and pins each gateway/LAN/WAN child namespace by descriptor.
Kernel rules, routes and per-network-namespace forwarding/strict TCP test
settings are accessed only through the fixture namespace. The fixture
validates a real new-table conflict leaves its sentinel and the other
table absent, applies the reviewed artifact, checks the installed rule
inventory/default-drop, and tests repeat refusal. Synthetic TCP/UDP nonce
echoes must observe the exact masqueraded peer and inverse conntrack
tuples. Denied peers, ports, unsolicited flows, wrong source and IPv6 are
tested against live locally verified listeners and routes with bounded
ingress/egress packet captures.

There is a significant kernel resource-policy distinction: upstream Linux
[`nf_conntrack_standalone.c`](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_conntrack_standalone.c)
backs `nf_conntrack_max` with a global value and makes it, the bucket
limit and expectation maximum read-only in child network namespaces.
**The CI fixture never writes any of these global values**, even when
inside the gateway namespace. It records before/after host readback, and
uses only a small bounded synthetic traffic set. The actual per-namespace
TCP-loose setting is checked in siblings and only changed in the isolated
gateway fixture. The requested offline conntrack limit is not enforced
by this test; every receipt retains `conntrack_limit_enforced=false` and
`deployment_ready=false`, even when the data-plane test succeeds. A
separately authorized deployment gate or validated resource accounting
remains required; limiting admitted flows alone does not bound all
kernel conntrack allocations.

No real NICs, host routes, host firewall rules, global conntrack sysctl
writes or external traffic are part of the fixture. Package/toolchain
retrieval is separate from isolated data-plane testing. Kernel/module
availability and the runner privilege model can block the gate; it must
fail rather than fall back to a host namespace or simulate a pass.

The hosted fixture alone accepts inherited forwarding-enabled defaults only
in its freshly created, fd-pinned, disconnected gateway namespace: it checks
that only loopback exists and no nonlocal IPv4 or IPv6 route exists in any
routing table, records inherited settings, disables both forwarding controls
before attaching links, and verifies zero plus unchanged sibling, outer and
host forwarding readbacks. This is test initialization, not permission to
disable forwarding on an existing or attached gateway.

Hosted CI run 51602023173 (job 159492870382) on the isolated fixture
confirmed real kernel syntax, atomic refusal of conflicting and duplicate
table transactions, initial disconnected forwarding disable, installed-rule
verification, strict TCP tracking and reverse-path-filter controls. The host
forwarding and global conntrack readbacks were unchanged. The fixture then
stopped during its local listener controls because an IPv6 synthetic nonce
contained a numeral disallowed by its closed nonce grammar. These are
partial observed kernel checks, not a passing full traffic test, confirmed
NAT forwarding, general deployment readiness or an enforced conntrack limit.
The corrected fixture keeps its existing nonce grammar and uses shared
fixed test inventories checked by its offline guard.

### Observed kernel fixture baseline

Hosted run **51603607978**, job **159498168500**, exact reviewed public
commit `920ca790d34911a66518fd99176a7c6467433133`, passed all 11 named
checks in this disposable topology. These include actual kernel syntax,
atomic new-table conflict and duplicate refusal, disconnected forwarding
disable, verified installed tables, strict per-namespace TCP tracking,
reverse-path-filter controls, real TCP/UDP masqueraded peer and return
nonce, denied-flow captures, and unchanged other namespace/global/host
readbacks. This demonstrates the frozen sample's actual isolated kernel
data plane, not a general deployment or every possible policy's correctness.
The recorded receipt explicitly retains `conntrack_limit_enforced=false`
and `deployment_ready=false`. The successful fixture does not grant or
exercise an ordinary Xeo application NAT capability.

## 0.89 separate administrator preflight (observation only)

Build the optional separate executable on Linux x86-64:

```sh
cargo build --locked --release -p xeo-cli --features gateway-preflight --bin xeo-gateway-provision
```

This is **not** a gateway installer. Normal `xeo` and native application
binaries retain their prior authority; the optional executable does not
create or enter namespaces, change routes/addresses, apply or delete nft
rules, enable/disable forwarding, or write any sysctl. A trusted administrator
or separate supervisor explicitly starts it inside the already dedicated
gateway network namespace, and inherits two live descriptors (not paths):
one for that exact namespace and one for its outside reference namespace.
It must hold exclusive/cooperative administrative control of the dedicated
namespace and provide a stable trusted root filesystem, procfs and genuine
standard `/usr/sbin/ip`, `/usr/sbin/nft`, `/usr/bin/sha256sum` and
`/usr/bin/timeout`. No elevated executable bit, automatic sudo, ambient
authority, or user-provided executable path is installed by Xeo. The trusted
launcher must close unrelated descriptors and sanitize its environment
before execution. The identity guard checks actual NS_GET_NSTYPE netns
descriptors and device/inode equality with current netns, inequality with
the supplied outside reference, and rechecks around each observation.
It is not proof against a malicious root/supervisor that lies about the
outside descriptor, changes the kernel/filesystem, or races the process.
There is no supported dedicated-host mode.

In addition to the exact original bounded policy source and the offline
plan directory, the trusted administrator independently supplies the canonical
policy SHA-256 they approve, exact intended LAN/WAN interface indices,
static interface addresses and WAN next hop. Paths are absolute, opened
through no-follow directory descriptors, regular bounded singly-linked
artifact files are checked for stable metadata, and the compiler reparses
the sealed source and regenerates the exact canonical policy, nft text,
report and all digests in memory. An edited or internally self-consistent
but unapproved policy is not authority. The v1 offline report continues
to use its frozen 0.88.0 compiler-format label so its exact bytes do not
change. Example syntax (descriptor values here are illustrative; do not
run on an existing or attached gateway):

```sh
xeo-gateway-provision preflight \
  --policy /approved/policy.xgw --plan /approved/plan \
  --approve-sha256 3e4040069281b8f76848ae07cb2946674932f47c7ae5374c172968509e79b464 \
  --namespace-fd 7 --outer-netns-fd 8 \
  --lan-address 10.20.0.1/24 --wan-address 198.51.100.1/24 \
  --wan-next-hop 198.51.100.10 --ingress-index 4 --egress-index 5
```

No mutation path exists in this first preflight. It requires IPv4 and IPv6
forwarding already disabled. It checks exactly loopback and the two named
approved, up Ethernet interfaces; exact approved static IPv4 addresses and
prefixes, no nonloopback IPv6 addresses; a closed static route inventory
with connected LAN/WAN routes, default via the approved on-link WAN next
hop, kernel local/loopback routes and standard routing rules. The observed Ethernet name/index/type is not proof of its peer, link kind,
physical identity or external authorization; absence of nft rules is not a
full hook/helper/offload audit. Unexpected
interfaces, addresses, routes, policy routing, nft table/chain/rule/flowtable
inventory, or unknown JSON schema fields fail closed. nft JSON must contain
only recognized schema-v1 metadata (no rule expressions admitted at all
for this preflight); a future apply stage needs independent normalization
and comparison of the complete effective installed rule AST, not just counts.
The tool consumes bounded trusted JSON with duplicate keys, unknown values,
unicode/escaped strings, arbitrary numbers and structural excess refused.
Exact kernel/tool representation support is deliberately narrow; harmless
unrecognized kernel/tool output may be refused rather than guessed. Two
complete topology/nft snapshots and repeated kernel settings checks must agree,
but this is not an atomic lock against privileged concurrent changes.

The preflight requires empty connection tracking and strict TCP tracking.
The actual observed global conntrack maximum must be no higher than the
approved requested maximum; exceeding it is a distinct nonzero
`refused-global-ceiling` result after all topology checks. Even if the
global ceiling is small enough, it is **not** an isolated per-policy resource
limit: the success status is `observed-prerequisites`, not deployment-ready.
All results retain `conntrack_limit_enforced=false`,
`deployment_ready=false`, and `kernel_applied=false`. Fixed read-only
tools run with clean environment, bounded output and trusted timeout wrapper;
this is not a hard wall-clock guarantee for kernel I/O or an untrusted rootfs.
Kernel/module lazy initialization is outside the configuration-write claim.
No global sysctl is written. No nft validation/apply, forwarding enable,
rollback or replacement is implemented in this executable.

A separate hosted-only preflight fixture constructs a new synthetic
disconnected topology and verifies the actual same compiled binary reaches
the global ceiling gate, with the expected refusal if the naturally
configured global maximum exceeds the requested bound. The fixture itself
sets only known per-network-namespace test controls and creates veth
interfaces/routes in a new namespace. It never adjusts global conntrack
limits. It observes before/after state and host read-only settings, and
refuses any unexplained change. Genuine standard tools are preferred;
the test-only fallback binds an exact root-private extracted nft wrapper
and ip tool in its already-private mount namespace, records tool hashes,
and forwards only the known read-only nft invocation. This fixture is not
part of the ordinary CLI or a production provisioning mechanism.

## 0.90 independently verified normalized rules and inactive atomic apply

**Experimental separately privileged host tool. No activation, replacement,
deletion, production deployment, or per-policy resource enforcement.** The
offline planner remains unchanged; this stage additionally narrows the
live rule-readback/apply subset to singleton allowed ports, supported by the
observed exact libnftables JSON schema. Offline port ranges remain supported,
but are refused before any apply until a separately verified real range
representation is available.

The earlier successful hosted diagnostic run 51608641188 (job 159515044938)
emitted all 22 exact synthetic nft JSON rows from the disposable namespace.
Their canonical compact sorted JSON SHA-256 is
`c947fb9a9f8b6761d1ee917bc336c44b78e40ab4bcc8f252f1da14d6359f3d40`;
the full captured synthetic observation is retained as
[the regression fixture](../validation/fixtures/gateway-nft-1.0.9-synthetic.json).
It includes the known TCP/UDP allow rules and complete drop/masquerade
inventory, not any host or customer networking configuration.

The new independent expected JSON rule model is generated directly from the
sealed typed policy, not from the observed JSON, editable plan or generated
nft text. It checks the two exact table families/names, base chain
type/hook/priority/policy, every ordered rule within its own chain, all typed
interface, packet CIDR/port, original conntrack direction/tuple, protocol,
state/status, exact TCP NEW flag mask and verdict/masquerade expressions.
Only positive kernel object handles are omitted from semantic comparison
(table handles are independent of table-local chain/rule handle uniqueness).
Unknown rows/fields, extra statements, duplicate objects/handles, changed
operators/values/ordering and unsupported schema/version are refused.
This first verifier accepts the exact observed nftables 1.0.9 release
`Old Doc Yak #3`, JSON schema 1. In that representation /32 is printed as
an address, and the decompiler elides the explicit conntrack protocol
comparison in TCP NEW rows that also have the exact TCP flags expression;
every other approved row must retain it. This is verification of the
**normalized, reified nft JSON**, not direct proof of the kernel's internal
instructions, a hostile kernel or malicious administrator. The actual
data-plane fixture remains a distinct necessary test.

The optional executable's read-only verification command independently reads
the actual nft rules twice inside the explicitly pinned namespace:

```sh
xeo-gateway-provision verify-rules \
  --policy /approved/policy.xgw --plan /approved/plan \
  --approve-sha256 3e4040069281b8f76848ae07cb2946674932f47c7ae5374c172968509e79b464 \
  --namespace-fd 7 --outer-netns-fd 8
```

The receipt `rules-match` means solely this normalized ruleset matched,
not that forwarding, topology, resource limits, peer identity or
deployment were verified. It never changes rules or forwarding.

The separately explicit mutation command is **apply-inactive**, with all
the exact 0.89 preflight arguments and an additional inherited
`--lease-fd N`. A trusted, root-owned supervisor provides one shared
namespace-specific singly-linked mode-0600 regular file whose entire
content is exactly the following (decimal actual namespace device/inode,
LF terminators):

```text
xeo-gateway-lease-v1
namespace DEVICE:INODE
```

The process checks file inode, owner, mode, link count and marker against
the pinned current namespace, reopens the validated descriptor through
trusted procfs into a **fresh open file description**, matches dev/inode,
and acquires a nonblocking exclusive advisory flock on that fresh OFD.
This prevents same-inherited-FD cooperative contenders from sharing a lock;
the supervisor must give every contender the same unique lease inode and
keep independently privileged administrative mutations excluded. It is not
a kernel namespace-wide lock or adversarial-root defense. The original
supervisor descriptor is not the lock; the exclusive lock ends when the
fresh OFD closes. The tool does not create or delete a lease file.

The preflight requires exact approved source/artifacts, both IPv4/IPv6
forwarding off, matching static interfaces/addresses/routes/policy rules,
empty nft inventory, strict TCP tracking, empty conntrack, known nft schema,
and repeated mutually consistent observations. The observed global
conntrack max must be no greater than the approved ceiling; a naturally
larger global max results in `refused-global-ceiling`, before any nft
transaction. Even a compliant global observation is not isolation of
resource usage per policy. The tool never changes global conntrack settings.

Only after all checks and while holding the lease, the tool sends the
fresh regenerated compiler new-table batch to fixed trusted nft check mode
(`-c -f -`), rechecks the complete original fresh namespace state, and
submits exactly that batch (`-f -`) in one atomic kernel transaction.
No editable artifact rule text, shell, general commands, create-overwrite
or delete/replace/flush operation is accepted. The complete independently
expected installed normalized AST and unchanged topology/global/strict/
count/forwarding controls must be observed twice. Even on confirmed
`installed-inactive`, both forwarding controls remain disabled:
`activation_attempted=false`, `deployment_ready=false`,
`conntrack_limit_enforced=false`. There is **no enable-forwarding code path**.

Before any apply attempt, syntax failure or preflight drift refuses with
no apply mutation; unknown state is not presented as a confirmed
rollback. If an apply attempt loses acknowledgement, a verified unchanged
empty ruleset and prerequisite state permits only `not-applied-confirmed`
under the trusted exclusive lease assumption. Otherwise any postattempt
failure or inconsistent readback is distinct `apply-unconfirmed-inactive`
if forwarding is confirmed off, or `indeterminate-forwarding` if it cannot
be confirmed. The receipt's `kernel_applied` is null for uncertain outcomes.
After an admitted mutation attempt only, emergency cleanup may write **zero
only** to the two known per-namespace forwarding controls after rechecking
the live pinned identity and lease, followed by actual readback; it never
touches a host/global setting or uncertain installed rules. No automatic
table deletion or retry. An already-forwarding or foreign environment
refused at initial preflight is not modified. Kernel I/O, receipt loss,
process death and malicious privileged changes remain distinct limitations.

The hosted test uses the earlier independently successful isolated fixture
to exercise the new native executable's live rule verifier, and uses its
separate static topology fixture to assert actual malformed lease/wrong
approval denial and the strict naturally excessive global ceiling apply
refusal with unchanged forwarding, rules and host observations. The
positive inactive apply gate is separate: a genuinely disconnected
disposable VM with its own kernel and guest-only configured global
ceiling is required. No positive apply, forwarding activation, production
resource bound or deployment is asserted merely from the hosted rejection
or from offline state-machine tests.

### Hosted readback and strict resource refusal: observed result

Hosted run **51609918073**, job **159519392814**, succeeded on the scoped
0.90 candidate: the prior isolated data-plane checks plus the new independent
native exact ruleset readback passed (12 named checks), and host observations
were unchanged. In its separate static topology fixture, actual
`apply-inactive` refused the independently observed global ceiling
262144 > requested 4096 with `apply_attempted=false`,
`kernel_applied=false`, `forwarding_enabled=false`, and
`activation_attempted=false`. This is a real negative precondition gate,
not a positive application result.

### Separate positive inactive-apply guest gate (candidate)

The optional hosted workflow `gateway-vm-inactive-acceptance.yml` is
restricted to an explicit dispatch or `gateway-vm-ci/**` branch. It runs
the separately compiled tool in an independently booted Linux x86-64 **TCG
QEMU guest**, not on the hosted runner's kernel. It requires no KVM,
privileged host command, paid cloud machine, attached host disk, NIC,
9p/virtiofs/shared host mount or monitor. It uses a fixed 768 MiB, one
virtual CPU, bounded QEMU execution and bounded serial capture.

An ordinary runner process creates private APT configuration/state/cache
with only the official Ubuntu noble, noble-updates and noble-security
archive sources and the installed official archive keyring. Authenticated
index metadata selects and locks each retrieved archive to one exact
version and SHA-256 for that run; every downloaded package is independently
matched to those signed-index values before private extraction. The matching
official signed kernel image and module packages, QEMU tools, and required
user-space tool packages are never installed onto the runner. This is
per-run authenticated version/digest locking, not a promise that future
Ubuntu package selections or whole initramfs builds are byte-identical.
The guest dependency and kernel/initramfs hashes are recorded; already
installed ordinary runner dependency libraries, if needed by trusted
extracted tools, are copied as bytes into the guest and individually
hashed. Direct Linux boot is not a Secure Boot chain attestation.

The guest initramfs is assembled without host mknod: its console/null device
entries exist only in the deterministic archive. The independently booted guest
creates the standard /dev/stdin symlink to /proc/self/fd/0 in its own
devtmpfs (never overwrites a path), and tests an actual pipe read through
that alias inside its pinned gateway namespace before the fixed nft -f -
invocation. A missing alias previously failed syntax check without application. The guest init requires
actual PID1, the exact disposable boot marker, the expected kernel release,
a boot ID different from the runner's, and a loopback-only initial NIC
inventory before the synthetic guest-only global conntrack configuration.
Only this independently booted guest kernel's test fixture sets its own
global conntrack maximum to 4096. This is **not** a provisioner action and
never changes the hosted runner's global settings. Guest and runner values
are recorded distinctly. Host observations are read-only; absent runner
sysctl files are reported as unavailable rather than loaded or written.

Within that guest an entirely synthetic separate network namespace and two
veth pairs are created, with IPv4 forwarding and IPv6 forwarding off. The
actual separately compiled administrator executable must now return
`installed-inactive` after the admitted atomic new-table transaction,
the separate real native `verify-rules` must match, and an actual repeated
apply must refuse the existing rules unchanged. Independent host-side
validation parses the guest's actual before/after JSON, compares the
complete normalized installed rule inventory against the independently
captured successful synthetic kernel sample with exact row field sets,
strict JSON types and duplicate-key rejection. The fixed guest setup and the
native preflight verify topology eligibility; independent host validation
verifies all other topology/settings remain unchanged, not a separate full
topology eligibility proof. There is deliberately no guest packet
forwarding activation or application deployment. This candidate workflow
must actually pass before any positive allowed-ceiling inactive application
claim. If the official package set, matching kernel module closure, tool
representation or guest receipt is unavailable, the gate fails rather than
using the runner's kernel or simulating success.

### Verified native inactive apply in the disconnected guest

Hosted run **51619994265**, job **159553195839**, confirmed actual
`installed-inactive` in a separately booted, disconnected guest kernel
with the observed guest-only global conntrack maximum set to 4096 by the
test fixture. The actual administrator executable applied the complete
new-table transaction, read back the exact independently normalized rules
twice, and refused a subsequent apply with the already-installed policy
unchanged. Separate native `verify-rules` succeeded, actual guest standard
input was verified, both forwarding controls remained zero, and the runner
host observations were unchanged. No production activation or per-policy
resource limit was implemented or proved.

### Next scoped candidate: guest-only traffic activation test

A separate **guest test fixture**, not the Xeo production tool, now
constructs three distinct guest-local network namespaces (gateway, LAN and
WAN) using two veth pairs only. The gateway retains the exact earlier
native preflight topology. The ordinary administrator binary has no new
capabilities or source changes: it must first complete its actual
`apply-inactive`, independent `verify-rules` and unchanged duplicate
refusal. The new fixture reuses the previously successful synthetic
hosted echo/route/capture functions in the independent guest, with signed
guest Python 3.12, tcpdump, conntrack and matching signed guest kernel
modules. No host packet traffic or privileges are added.

Only after the already-admitted native transaction, exact readback,
distinct pinned guest namespace identities, actual local listener and
route controls, and an actual preactivation UDP no-forward capture with
empty conntrack, the test fixture explicitly enables **only IPv4** in the
synthetic gateway. It records native exact rule readback before, while
enabled and after cleanup. Guest-only reverse-path-filter controls are
set to zero and verified after enabling, to distinguish rule-level spoof
denial from reverse-path-filter denial. IPv6 forwarding is never enabled,
and this profile has no routable guest IPv6 path; the earlier separately
observed routed IPv6 denial is not repeated or overstated here.

The candidate requires actual allowed TCP443 and UDP53 synthetic nonce
echoes and masqueraded observed peer, inverse original/reply conntrack
tuples, six actual scoped denied flows with locally verified listeners
and routes (wrong TCP/UDP ports, unauthorized peer, unsolicited inbound,
LAN source spoof and WAN source spoof), exact ingress capture and zero
egress matches/kernel drops. No denied nonce may arrive at a listener.
The guest fixture must disable its own gateway forwarding and verify both
controls zero even on errors; the guest PID1 has an additional zero-only
guarded fallback if the traffic subprocess fails. Rules are never replaced
or deleted. Lost or unverified cleanup never qualifies as success; abrupt
guest termination is not a confirmed cleanup receipt. The QEMU guest
has no runner NIC/host disk/share, so the synthetic network cannot reach
the runner's host network.

The host independently validates the exact native-installed normalized
rules against the captured synthetic kernel sample, rules/topology
unchanged throughout, all actual nonce/peer/tuple/capture and exact
namespace/shutdown observations, and unchanged runner host observations.
The guest **observed** global conntrack ceiling remains 4096 and actual
small synthetic counts are recorded. This does not establish a hard
admission bound or per-policy state isolation, because connection tracking
allocation may precede filtering and a global threshold is not a
per-policy resource control. No general activation, deployment, resource
enforcement, throughput, replacement or HA claim is made. A real complete
hosted guest traffic test must pass before reporting the narrowly scoped
positive result.

### Separate disconnected-guest saturation acceptance (proposed; not deployment)

The preceding 4096-ceiling guest traffic fixture actually passed on hosted
run 51626765700 (job 159575879473): exact native inactive install/readback,
duplicate refusal, one preactivation denied flow, two allowed TCP/UDP
flows, six active denials, confirmed zero forwarding on exit and unchanged
runner host. This section is a **separate** prospective test, not a claim
that the saturation test has run. The original fixture and provisioner
remain unchanged.

The new `gateway-saturation-ci/**` hosted branch uses the same disconnected
QEMU runner and signed package/kernel closure, with a separately fixed
max-64 policy, canonical source SHA
`85b15d94c52c5ed546c02ac71da2172afd6c8d3977e9b26bb62ee64d12f40ae7`
and plan SHA
`1deded2646e49399cd256d1acbf99ae8721274eafd65ea60a17a2e3a63f541f0`.
The nft rules are byte-identical to the previous sample: the explicit
ceiling remains an admission prerequisite, not an embedded packet rule.
Only the independently booted guest kernel sets its own global ceiling
to 64; no hosted runner global write, mutation of real networking,
production activation command or paid external resource is introduced.
The existing native apply-inactive and exact independent readback gates,
pinned namespace IDs, topology, preactivation denial and mandatory
zero-only forwarding cleanup are retained.

The controlled guest endpoint owns 64 distinct UDP sockets on exact LAN
ports 40000–40063; the fixed synthetic WAN listener is
192.0.2.53:53. Actual nonce echoes must show the masqueraded peer,
two rounds separated by 2.5 seconds, and exact original/reply
`[ASSURED]` tuples with a quiescent observed count of 64 before pressure.
Four sequential additional, distinct source ports 40064–40067 each
require an exact observed ingress packet, zero egress and zero capture
loss, client timeout, an increased actual kernel drop counter, no
observed increase in the early-drop counter and another count of 64.
All original tuples must still match and a retained socket must echo
again. The independent host oracle checks every nonce and listener
mapping, tuple, counter and final readback; synthetic offline receipt
mutations are negative tests only. Failures never become success and
forwarding cleanup must be confirmed. Actual guest execution is required
before this experiment can be called passed.

The kernel resource semantics are materially narrower than a hard cap.
Upstream Linux v6.8
[`nf_conntrack_standalone.c`](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nf_conntrack_standalone.c)
backs max/buckets/expect-max with shared kernel values and makes them
read-only for noninitial network namespaces. Its
[`nf_conntrack_core.c`](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nf_conntrack_core.c)
increments the namespace allocation count before testing the nonzero
shared maximum, attempts early eviction and may reject allocation. Its
early eviction path skips assured and other-namespace entries, but is
not a general no-eviction guarantee. The
[UDP tracker](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nf_conntrack_proto_udp.c)
uses a stream threshold before marking a bidirectional flow assured.
Thus completed sampled counts are not a bound on transient allocation,
total kernel memory, all namespaces or all per-policy traffic. Neither
packet counters nor post-conntrack matching are hard admission memory
accounting. This experiment is limited to observed stable flows and
bounded sequential pressure in this guest; it does not establish that
a 65th flow always fails or that existing traffic can never be evicted.
The receipts continue to report `conntrack_limit_enforced=false` and
`deployment_ready=false`. A fail-closed kernel-expiring lifecycle lease
is a separate future milestone, not implemented here.

### Separate one-shot kernel lease expiry fixture (prospective)

The `gateway-lease-ci/**` workflow is a separate disconnected QEMU test
using the unchanged native inactive apply, existing approved 4096 policy
and prior actual independent readback. It is neither a provisioner
activation option nor part of ordinary app authority. No changes are
made to the normal data-plane or separately scoped saturation fixtures.
The test-only fixture creates one **additional** inet table, an empty
single-key timed set and one base forward chain at priority -10, before
the original native default-drop forward hook at priority 0. Its only
rule is a positive `meta nfproto @live accept` lookup, with the base
policy drop. The set is limited to size one, flags timeout, a fixed
15-second timeout, and only the IPv4 key is ever created. There is no
packet-path element update, renewal, broad command, catch-all, owner
or dormant flag, deletion, replacement or flow offload.

As documented in the [nft verdict and set semantics](https://netfilter.org/projects/nftables/manpage.html),
an early base-chain accept cannot override a later base-chain drop,
whereas a drop is terminal. The earlier gate is therefore an
additional conjunct on both directions of the original forwarded
traffic, not a bypass of the sealed original route/port/conntrack
filters. Kernel v6.8
[hash-set lookup](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nft_set_hash.c)
uses an expiry check in the actual lookup independently of later
garbage collection; the [lookup expression](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/netfilter/nft_lookup.c)
breaks a rule on a missing non-catch-all element. The fixture must
verify the actual kernel-deparsed structural AST, exact type and
singleton timeout element where present. Any unrecognized representation
fails closed. The native verifier remains authoritative for the
original exact two-table inventory **before** the extra table exists;
no claim is made that it accepts the composite. An independent
fixture-only host oracle verifies the complete unchanged original
inventory plus the exact extra table, set, chain and rule with stable
object identities, before, during and after expiry.

Only after the actual native inactive install and exact readback, an
empty lease gate, pinned namespace and topology checks does the
test-only guest enable IPv4 forwarding with IPv6 off. An allowed
destination must be blocked with the gate empty even with forwarding
enabled. A tiny guest-only supervisor independently opens and locks
the same root-private namespace-bound lease inode in a fresh open
file description, rechecks actual state, and performs a single fixed
create-element operation with the 15-second lifetime. No renewal is
implemented. Actual admitted UDP and TCP traffic and an exact
retained bidirectional UDP tuple, made ASSURED before death, must
work while the original forbidden port remains blocked. The exact
supervisor is then SIGKILLed: no library cleanup or renewal can run
in that process. The gate must still be live immediately after the
kill and expire in the kernel during bounded observation, while
IPv4 forwarding remains enabled.

A never-admitted source port distinct from all prior active UDP
source ports must then fail, as must the exact retained socket and
the reverse packet sent by the live original listener to the actual
retained NAT mapping. Each requires a real source/destination ingress
capture, zero egress with clean capture statistics, client timeout,
actual route/receiver controls, and a still-present ASSURED original
and inverse tuple. Final zero-only forwarding shutdown is mandatory
even on failure (with the existing guest PID1 fallback), and neither
the original rules nor other guest/runner namespaces may change.
Receipts are scoped to this experiment and not production authority.
Offline mutation tests are not guest execution; a successful actual
hosted run is required. No claim is made of immediate disconnect on
supervisor death, a hard wall-clock deadline, in-flight packet
revocation, kernel resource quota, HA, malicious administrator
resistance or deployment readiness.

The first armed-gate diagnostic on hosted run 51634855919, job
159602917295, observed nft 1.0.9's actual IPv4 element representation:
the enclosing set reports the exact 15-second timeout, while its
element has only the IPv4 value and remaining seconds (observed 14).
The exact four synthetic rows are retained in
`validation/fixtures/gateway-lease-nft-1.0.9-active.json`
(SHA-256 `44c47cd0a2f1fb141b05fb88c54903b6db578071d09bdf729a6fdd96ac72dc98`).
That run was a **failed strict representation check**, not a successful
lease lifecycle test. The revised independent checkers admit only this
observed inherited-timeout schema, with the exact enclosing timeout
and positive remaining time for confirmed arm/live observations. A
displayed zero remaining seconds during polling is still an element,
not proof of empty/expired state. Actual absence and the real packet
denial and shutdown checks remain required.

### Separate one-use explicit renewal fixture (prospective)

The preceding kernel-expiring lease lifecycle passed on actual hosted
run 51636112065, job 159607095488: native inactive install and exact
fixture-only gate, verified supervisor SIGKILL, actual gate expiry
while IPv4 forwarding was still enabled, new and retained traffic in
both directions denied with retained conntrack state, and verified
forwarding shutdown and unchanged runner host. That result is not
proof of renewal or production suitability.

The new `gateway-lease-renewal-ci/**` disconnected guest experiment
retains that exact prior fixture and rules, native 4096 policy and
15-second timeout; it makes no changes to the provisioner, original
traffic, saturation, or one-shot lease sources. A trusted guest
parent sends a single bounded exact renewal authorization over an
inherited private pipe to its pinned supervisor. The fixed command
is bound to the existing policy and plan hashes, actual guest boot
identity, gateway namespace token, one sequence value and fresh
monotonic timestamp. The supervisor retains its root-private
namespace-bound independently opened exclusive lease OFD throughout.
No network or packet data can authorize renewal. It consumes the
one-use authorization before any check or mutation and requires
repeated exact observed live original rules, gate object identities,
positive remaining time of at least five seconds, actual topology,
namespace and lease identity, strict forwarding/tracking settings,
global ceiling and bounded observed nonempty count. Check mode must
not increase remaining time; authorization and safety margin checks
are repeated before mutation.

The only proposed renewal mutation is one fixed atomic batch:
delete the exact existing IPv4 element, then create the exact same
key with the 15-second inherited set timeout. No standalone delete
or recreate, add-if-absent, packet-path refresh, renewal loop,
fallback or retry. An expired/missing prerequisite, invalid command,
check error, ambiguous acknowledgement or unknown readback is failure,
never a grant of another lease. The atomic replacement semantics
must be verified on the actual tested nftables/kernel, not inferred
from the script. There is no malicious concurrent administrator
or worst-case real-time guarantee; in particular, transaction
preparation and commit can straddle an expiration deadline. This is
not a theorem of uninterrupted service or impossibility of a
gap/reopen under arbitrary scheduling. The fixture requires a
conservative positive observed margin before the exact bounded
operation.

The independent receipt requires extended observed remaining time
after renewal, a countdown tick before replaying the consumed
authorization, and no observed lifetime increase after the replay
refusal. The exact same retained ASSURED socket and a distinct
previously unused UDP socket must actually echo beyond the
conservative original arm acknowledgement plus 15 seconds, with
actual full inverse NAT tuple and listener evidence. The original
forbidden TCP port must still be denied. Then the exact supervisor
is SIGKILLed while the renewed lease is observed active; no further
authorization is possible. Actual empty lease with IPv4 forwarding
still enabled, captured denial of a new-flow and original/reply
retained-flow packets, matching retained conntrack, and the
mandatory final zero-only forwarding shutdown are required.
All outputs preserve `deployment_ready=false` and
`conntrack_limit_enforced=false`. This is an isolated proposed
one-time experiment, not a production daemon, automatic renewal
mechanism, user identity or production lifecycle claim. Offline
receipt and authorization tests are not actual guest execution.

### Native guest-only arm and revoke (prospective fixture)

The explicit renewal experiment passed on hosted run 51638245895,
job 159614212576. The next experiment does not add renewal to a native
binary. It moves the one-shot arm and explicit revoke operations from
a Python guest fixture into a separate Rust administrator **CI test
binary**, built only with the nondefault `gateway-lease-ci-fixture`
feature as `xeo-gateway-lease-fixture`. This binary is not part of the
ordinary application or release-package tools, and the existing
`xeo-gateway-provision` dispatch has no new activation command. No
compiler-generated application, production activation, ordinary
network authority, forwarding-enable primitive, route mutation, global
sysctl change, renewal or table deletion is introduced.

The fixture executable independently requires Linux x86-64 guest root,
a separately booted trusted guest marker, different runner/guest boot
IDs, exact kernel release, the inherited pinned actual target and
distinct outer network namespace descriptors, the existing
root-private namespace-bound lease file reopened into a fresh
exclusive locked OFD, and an inherited read-only private pipe
control descriptor. The marker and supplied outer descriptor express
the trusted disconnected fixture boundary, not a cryptographic
attestation against a malicious administrator. The actual hosted
wrapper still independently verifies the boot/no real NIC and
unchanged runner host. Exact fixed policy/plan hashes and sealed
artifact regeneration, known LAN/WAN addresses, actual interface
indexes, complete topology, strict tracking and global observation
prerequisites are checked with the existing native verifier.

Python remains the **test harness** that installs the exact additional
empty gate and enables IPv4 forwarding in the disconnected guest
after native inactive apply. The new native executable independently
parses and verifies the complete composite using the original sealed
policy AST checker on the original subset and the exact separately
observed nft 1.0.9 lease AST on the four extra rows. The existing
unsigned JSON reader remains strict on the ordinary path; the
feature-only fixture parser supports the exact negative priority
literal -10 as a special typed sentinel, admissible only in the
exact fixture gate checker. The supervisor requires the initially
empty gate and count zero, checks state twice and again after check
mode, then performs only the fixed one-key create-element operation.
A positive verified actual remaining lifetime is required before an
arm receipt. No raw nft file, input command or packet data is used
to generate mutations.

The native process holds its lease until one explicit bounded revoke
frame, cancellation/failure, or bounded control wait. The exact
one-use frame is bound to the fixed policy/plan hashes and actual
boot/namespace identity. An actual live exact gate is needed for
explicit revoke, and only one fixed delete-element operation is
permitted, not deletion of a chain/table/rule. Check mode and fresh
verification precede it; an absent readback twice with unchanged
original and gate structure is mandatory for a revoked receipt.
Already absent before mutation is a distinct no-mutation result.
Unknown/failure after admitted mutation returns distinct failed or
unconfirmed receipt with best-effort verified zero-only forwarding
cleanup in the pinned namespace, and the independent guest PID1
fallback remains. No retry or rearm. A killed supervisor during a
trusted tool invocation is not claimed to stop that in-flight
subprocess instantaneously; the actual kill experiment is after a
confirmed arm and with no mutation in flight.

The separate `gateway-native-lease-ci/**` matrix runs two fresh guest
variants: actual native arm then SIGKILL/expiry, and actual native
arm then one explicit revoke. Both require actual invalid approval,
alias namespace and independently held lease contention refusal,
the initial empty lease denial, valid live original/retained
traffic and forbidden-port denial, then actual closed-gate denial
of new and retained original/reply packets with IPv4 forwarding
still enabled and the retained conntrack tuple still present. Final
zero-only forwarding shutdown and unchanged original rules and
runner host remain required. Variant receipts distinguish actual
kernel expiry from explicit native revocation. Unit control-pipe and
AST tests and offline host receipt mutations do not prove guest
execution. No production, resource-bound enforcement, automatic
renewal, HA or hard wall-clock claim is enabled. Both variants
require actual hosted kernel verification.

The private revoke pipe is a one-use fixed stream authorization, not
a general message transport: an exact valid frame permits only the
one restrictive revoke; later unobserved bytes cannot invoke another
operation. The supervisor does not wait for EOF after the complete
valid frame. The trusted fixed tool timeout and guest watchdog are
bounded fixture controls, not a hard deadline proof for every
possible tool or scheduler failure.
