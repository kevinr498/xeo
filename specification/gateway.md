# Native systems networking: proposed NAT gateway scope

**Planned, not implemented.** Ordinary Xeo HTTP listeners terminate a single
application-layer request on an approved loopback port. They are not packet
forwarders, routers, firewalls or NAT gateways. The two-field JSON POST profile
adds no gateway privileges, and no released manifest grants this functionality.

A future Xeo systems/gateway profile must be separately named and explicitly
authorized. It must fail closed before forwarding begins when the approved
configuration cannot be installed or verified. The first reference target is
Linux, using audited kernel-native netfilter/nftables for data-plane NAT and
connection tracking, not a user-space raw-packet bypass. Rule provisioning must
be performed by a separately privileged and reviewed provisioner, with only
the minimum required namespace-scoped kernel authority. Ordinary application
executables must never inherit unrestricted raw sockets, netlink, administrative
capabilities, arbitrary command execution, or rights to edit routes/firewalls.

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
