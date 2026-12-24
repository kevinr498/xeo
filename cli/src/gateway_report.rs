//! Exact immutable v1 offline report, shared with read-only preflight.
use xeo_compiler::gateway::GatewayPolicy;
pub(crate) fn report(
    policy: &GatewayPolicy,
    raw: &[u8],
    canonical: &str,
    nft: &str,
    hash: impl Fn(&[u8]) -> Result<String, String>,
) -> Result<(String, String), String> {
    let rule_rows = policy
        .rules()
        .iter()
        .map(|r| {
            format!(
                "{{\"protocol\":\"{}\",\"destination\":\"{}\",\"ports\":\"{}\"}}",
                r.protocol(),
                r.destination(),
                r.ports()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let base=format!(concat!(
      "{{\n  \"format\": \"xeo-gateway-offline-plan-v1\",\n",
      "  \"policy_version\": \"xeo-gateway-v1\",\n",
      "  \"compiler_version\": \"{}\",\n",
      "  \"source_sha256\": \"{}\",\n",
      "  \"canonical_policy_sha256\": \"{}\",\n",
      "  \"nft_rules_sha256\": \"{}\",\n",
      "  \"ingress\": \"{}\",\n  \"egress\": \"{}\",\n  \"lan\": \"{}\",\n",
      "  \"nat\": \"ipv4-masquerade-only\",\n  \"ipv6_forward\": \"deny\",\n",
      "  \"forward_default\": \"drop\",\n  \"allow\": [{}],\n",
      "  \"required_conntrack_max\": {},\n  \"conntrack_limit_enforced\": false,\n",
      "  \"kernel_validated\": false,\n  \"kernel_applied\": false,\n  \"host_network_modified\": false,\n",
      "  \"preconditions\": [\"dedicated isolated namespace, initially disabled forwarding and empty connection tracking\",",
      "\"verify exact interface identities, addresses, routes and no competing hooks, tables, flowtables, helpers or NAT mappings\",",
      "\"separately verified namespace conntrack bound, strict TCP tracking and reviewed timeout/resource limits\",",
      "\"separately authorized privileged provisioner validates kernel syntax and atomic new-table transaction; verify effective state before enabling forwarding\"],\n",
      "  \"limitations\": [\"offline artifact only; no actual kernel syntax, application, route, rollback, state or NAT data-plane proof\",",
      "\"IPv4 TCP/UDP outbound masquerade only; no static SNAT, DNAT, IPv6 forwarding, related traffic, general routing, or global routability claim\",",
      "\"new tables only; no update, delete or flush of existing rules; no ordinary application gateway authority\",",
      "\"artifact publication requires caller-owned stable output parent; no hostile same-UID or crash durability guarantee\"]\n}}\n"),
      "0.88.0",hash(raw)?,hash(canonical.as_bytes())?,hash(nft.as_bytes())?,policy.ingress(),policy.egress(),policy.lan(),rule_rows,policy.conntrack_max());
    let plan_hash = hash(base.as_bytes())?;
    let report = format!(
        "{},\n  \"plan_sha256\": \"{plan_hash}\"\n}}\n",
        base.strip_suffix("\n}\n").expect("fixed report")
    );
    Ok((report, plan_hash))
}
