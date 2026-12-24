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
