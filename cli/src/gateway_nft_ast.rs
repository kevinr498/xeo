//! Independent expected *normalized nft JSON* for the exact supported
//! compiler policy subset. Built from sealed typed policy, never from the
//! generated nft text, editable report or observed JSON. Scope is the
//! observed libnftables 1.0.9 representation, not a kernel-bytecode proof.
use super::*;
use xeo_compiler::gateway::{AllowRule, Cidr, Protocol};
const FILTER: &str = "xeo_gateway_filter_v1";
const NAT: &str = "xeo_gateway_nat_v1";
const FILTER_CHAIN: &str = "forward";
const NAT_CHAIN: &str = "postrouting";
type Rule = Vec<Json>;
type Inventory = (Vec<Rule>, Vec<Rule>);

// The independent actual capture contains /24 and /32 CIDR and singleton
// ports. Do not guess libnftables's range normalization before a separately
// verified range capture; reject such policy *before* any mutation.
pub(super) fn supported(p: &GatewayPolicy) -> R<()> {
    req(
        p.rules()
            .iter()
            .all(|r| r.ports().first() == r.ports().last()),
        "inactive apply verifier supports singleton ports only",
    )
}
fn object(items: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
    Json::Obj(items.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}
fn one(k: &'static str, v: Json) -> Json {
    object([(k, v)])
}
fn string(s: impl Into<String>) -> Json {
    Json::Str(s.into())
}
fn numv(n: impl Into<u64>) -> Json {
    Json::Num(n.into())
}
fn meta(k: &'static str) -> Json {
    one("meta", one("key", string(k)))
}
fn ct(k: &'static str) -> Json {
    one("ct", one("key", string(k)))
}
fn orig(k: &'static str) -> Json {
    one(
        "ct",
        object([("dir", string("original")), ("key", string(k))]),
    )
}
fn payload(proto: &str, field: &str) -> Json {
    one(
        "payload",
        object([("protocol", string(proto)), ("field", string(field))]),
    )
}
fn condition(left: Json, op: &'static str, right: Json) -> Json {
    one(
        "match",
        object([("left", left), ("op", string(op)), ("right", right)]),
    )
}
fn eq(left: Json, right: Json) -> Json {
    condition(left, "==", right)
}
fn bit(left: Json, right: &'static str) -> Json {
    condition(left, "in", string(right))
}
fn verdict(name: &'static str) -> Json {
    one(name, Json::Null)
}
fn cidr(c: Cidr) -> Json {
    if c.prefix() == 32 {
        string(c.first().to_string())
    } else {
        one(
            "prefix",
            object([
                ("addr", string(c.first().to_string())),
                ("len", numv(c.prefix())),
            ]),
        )
    }
}
fn ifname(key: &'static str, name: &str) -> Json {
    eq(meta(key), string(name))
}
fn pkt_ip(key: &str, value: Json) -> Json {
    eq(payload("ip", key), value)
}
fn tcp_new_flags() -> Json {
    eq(
        one(
            "&",
            Json::Array(vec![
                payload("tcp", "flags"),
                Json::Array(
                    ["fin", "syn", "rst", "ack"]
                        .into_iter()
                        .map(string)
                        .collect(),
                ),
            ]),
        ),
        string("syn"),
    )
}
fn drops(p: &GatewayPolicy) -> Vec<Rule> {
    let lan = p.lan();
    let ingress = p.ingress();
    let egress = p.egress();
    vec![
        vec![eq(meta("nfproto"), string("ipv6")), verdict("drop")],
        vec![
            eq(
                ct("state"),
                one(
                    "set",
                    Json::Array(vec![string("invalid"), string("untracked")]),
                ),
            ),
            verdict("drop"),
        ],
        vec![bit(ct("status"), "dnat"), verdict("drop")],
        vec![
            ifname("iifname", ingress),
            condition(payload("ip", "saddr"), "!=", cidr(lan)),
            verdict("drop"),
        ],
        vec![
            ifname("iifname", ingress),
            pkt_ip("saddr", string(lan.first().to_string())),
            verdict("drop"),
        ],
        vec![
            ifname("iifname", ingress),
            pkt_ip("saddr", string(lan.last().to_string())),
            verdict("drop"),
        ],
        vec![
            ifname("iifname", egress),
            pkt_ip("saddr", cidr(lan)),
            verdict("drop"),
        ],
        vec![
            ifname("oifname", ingress),
            pkt_ip("daddr", string(lan.first().to_string())),
            verdict("drop"),
        ],
        vec![
            ifname("oifname", ingress),
            pkt_ip("daddr", string(lan.last().to_string())),
            verdict("drop"),
        ],
    ]
}
#[derive(Clone, Copy)]
enum Flow {
    New,
    Established,
    Reply,
}
fn flow(p: &GatewayPolicy, r: AllowRule, kind: Flow, nat: bool) -> Rule {
    let lan = p.lan();
    let remote = r.destination();
    let reply = matches!(kind, Flow::Reply);
    let new = matches!(kind, Flow::New);
    let proto = match r.protocol() {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    let port = numv(r.ports().first());
    let (i, o, src, dst, port_field, direction) = if reply {
        (p.egress(), p.ingress(), remote, lan, "sport", "reply")
    } else {
        (p.ingress(), p.egress(), lan, remote, "dport", "original")
    };
    let mut row = vec![
        ifname("iifname", i),
        ifname("oifname", o),
        pkt_ip("saddr", cidr(src)),
        pkt_ip("daddr", cidr(dst)),
        eq(payload(proto, port_field), port.clone()),
        eq(ct("direction"), string(direction)),
        eq(orig("ip saddr"), cidr(lan)),
        eq(orig("ip daddr"), cidr(remote)),
    ];
    // Observed 1.0.9 JSON decompiler elides the explicit ct protocol
    // dependency solely in TCP NEW rows with the subsequent TCP flags
    // expression. The independent model permits that exact observed shape
    // only; all other rules must include the ct protocol comparison.
    // This is verification of the decompiled normalized rule AST, not an
    // independent claim about elided kernel instructions.
    if !(new && r.protocol() == Protocol::Tcp) {
        row.push(eq(ct("protocol"), string(proto)));
    }
    row.push(eq(orig("proto-dst"), port));
    row.push(bit(ct("state"), if new { "new" } else { "established" }));
    if new && r.protocol() == Protocol::Tcp {
        row.push(tcp_new_flags());
    }
    if !new {
        row.push(bit(ct("status"), "snat"));
    }
    row.push(verdict(if nat { "masquerade" } else { "accept" }));
    row
}
fn expected(p: &GatewayPolicy) -> R<Inventory> {
    supported(p)?;
    let mut f = drops(p);
    let mut n = Vec::new();
    for r in p.rules() {
        f.push(flow(p, *r, Flow::New, false));
        f.push(flow(p, *r, Flow::Established, false));
        f.push(flow(p, *r, Flow::Reply, false));
        n.push(flow(p, *r, Flow::New, true));
    }
    Ok((f, n))
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Table {
    Filter,
    Nat,
}
impl Table {
    fn names(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        u64,
        &'static str,
    ) {
        match self {
            Self::Filter => ("inet", FILTER, FILTER_CHAIN, "filter", "forward", 0, "drop"),
            Self::Nat => ("ip", NAT, NAT_CHAIN, "nat", "postrouting", 100, "accept"),
        }
    }
    fn identify(family: &str, table: &str) -> R<Self> {
        match (family, table) {
            ("inet", FILTER) => Ok(Self::Filter),
            ("ip", NAT) => Ok(Self::Nat),
            _ => Err("unexpected nft table identity"),
        }
    }
}
fn handle(j: &Json) -> R<u64> {
    let h = num(j, "handle")?;
    req(h > 0, "invalid nft kernel handle")?;
    Ok(h)
}
fn supported_metadata(row: &Json) -> R<()> {
    fields(row, &["metainfo"])?;
    let m = row.get("metainfo")?;
    fields(m, &["version", "release_name", "json_schema_version"])?;
    same(m, "version", "1.0.9")?;
    same(m, "release_name", "Old Doc Yak #3")?;
    req(
        num(m, "json_schema_version")? == 1,
        "unsupported nft JSON schema",
    )?;
    Ok(())
}
pub(super) fn supported_empty(actual: &Json) -> R<()> {
    empty_nft(actual)?;
    supported_metadata(&actual.get("nftables")?.array()?[0])
}
pub(super) fn verify(p: &GatewayPolicy, actual: &Json) -> R<()> {
    let (want_f, want_n) = expected(p)?;
    fields(actual, &["nftables"])?;
    let rows = actual.get("nftables")?.array()?;
    req(
        rows.len() == 5 + want_f.len() + want_n.len(),
        "nft inventory count differs",
    )?;
    supported_metadata(&rows[0])?;
    let mut tables = BTreeSet::new();
    let mut chains = BTreeSet::new();
    let mut handles = BTreeSet::new();
    let mut actual_f = Vec::new();
    let mut actual_n = Vec::new();
    for row in &rows[1..] {
        let o = row.obj()?;
        req(o.len() == 1, "nft row must have exactly one object")?;
        if let Some(t) = o.get("table") {
            fields(t, &["family", "name", "handle"])?;
            let kind = Table::identify(text(t, "family")?, text(t, "name")?)?;
            handle(t)?; // table handle is independent of chain/rule handles.
            req(tables.insert(kind), "duplicate nft table")?;
        } else if let Some(c) = o.get("chain") {
            fields(
                c,
                &[
                    "family", "table", "name", "handle", "type", "hook", "prio", "policy",
                ],
            )?;
            let kind = Table::identify(text(c, "family")?, text(c, "table")?)?;
            let (_, _, name, typ, hook, prio, policy) = kind.names();
            same(c, "name", name)?;
            same(c, "type", typ)?;
            same(c, "hook", hook)?;
            req(num(c, "prio")? == prio, "unexpected nft chain priority")?;
            same(c, "policy", policy)?;
            req(
                chains.insert(kind) && handles.insert((kind, handle(c)?)),
                "duplicate nft chain or handle",
            )?;
        } else if let Some(r) = o.get("rule") {
            fields(r, &["family", "table", "chain", "handle", "expr"])?;
            let kind = Table::identify(text(r, "family")?, text(r, "table")?)?;
            same(r, "chain", kind.names().2)?;
            req(
                handles.insert((kind, handle(r)?)),
                "duplicate nft chain/rule handle",
            )?;
            let expr = r.get("expr")?.array()?.to_vec();
            match kind {
                Table::Filter => actual_f.push(expr),
                Table::Nat => actual_n.push(expr),
            }
        } else {
            return Err("unexpected nft rule object");
        }
    }
    req(
        tables.len() == 2 && chains.len() == 2,
        "incomplete nft table/chain inventory",
    )?;
    req(actual_f == want_f, "normalized forward rule AST differs")?;
    req(actual_n == want_n, "normalized masquerade rule AST differs")
}
#[cfg(test)]
mod tests {
    use super::*;
    const ACTUAL: &[u8] =
        include_bytes!("../../validation/fixtures/gateway-nft-1.0.9-synthetic.json");
    fn policy() -> GatewayPolicy {
        GatewayPolicy::parse(include_str!("../../examples/gateway_ipv4/policy.xgw")).unwrap()
    }
    fn rows(j: &mut Json) -> &mut Vec<Json> {
        let Json::Obj(x) = j else { panic!() };
        let Json::Array(a) = x.get_mut("nftables").unwrap() else {
            panic!()
        };
        a
    }
    fn row<'a>(j: &'a mut Json, k: &str) -> &'a mut BTreeMap<String, Json> {
        let Json::Obj(o) = j else { panic!() };
        let Json::Obj(i) = o.get_mut(k).unwrap() else {
            panic!()
        };
        i
    }
    #[test]
    fn captured_actual_kernel_ast_matches_independent_model() {
        assert_eq!(
            hash(ACTUAL).unwrap(),
            "c947fb9a9f8b6761d1ee917bc336c44b78e40ab4bcc8f252f1da14d6359f3d40"
        );
        let p = policy();
        let j = gateway_preflight_json::parse_ruleset(ACTUAL).unwrap();
        verify(&p, &j).unwrap();
        let wrong = GatewayPolicy::parse(&p.canonical().replace("443-443", "444-444")).unwrap();
        assert!(verify(&wrong, &j).is_err());
        let wider = GatewayPolicy::parse(&p.canonical().replace("443-443", "443-444")).unwrap();
        assert!(supported(&wider).is_err());
        assert!(verify(&wider, &j).is_err());
    }
    #[test]
    fn every_observed_rule_and_predicate_required() {
        let p = policy();
        let j = gateway_preflight_json::parse_ruleset(ACTUAL).unwrap();
        for i in 1..22 {
            let mut bad = j.clone();
            rows(&mut bad).remove(i);
            assert!(verify(&p, &bad).is_err(), "removed row {i}");
            let mut bad = j.clone();
            let r = rows(&mut bad)[i].clone();
            rows(&mut bad).push(r);
            assert!(verify(&p, &bad).is_err(), "duplicated row {i}");
            if let Some(expr) = rows(&mut j.clone())[i]
                .optional("rule")
                .and_then(|r| r.optional("expr"))
            {
                for k in 0..expr.array().unwrap().len() {
                    let mut bad = j.clone();
                    let Json::Array(e) =
                        row(&mut rows(&mut bad)[i], "rule").get_mut("expr").unwrap()
                    else {
                        panic!()
                    };
                    e[k] = verdict("accept");
                    if e[k] != expr.array().unwrap()[k] {
                        assert!(verify(&p, &bad).is_err(), "changed row {i} expression {k}");
                    }
                    let mut bad = j.clone();
                    let Json::Array(e) =
                        row(&mut rows(&mut bad)[i], "rule").get_mut("expr").unwrap()
                    else {
                        panic!()
                    };
                    e.remove(k);
                    assert!(verify(&p, &bad).is_err(), "removed row {i} expression {k}");
                }
            }
        }
        let mut bad = j.clone();
        rows(&mut bad).swap(3, 4);
        assert!(verify(&p, &bad).is_err());
        for (i, k, field, value) in [
            (0, "metainfo", "version", string("1.1.0")),
            (2, "chain", "policy", string("accept")),
            (2, "chain", "prio", numv(1u64)),
            (3, "rule", "handle", numv(1u64)),
            (3, "rule", "comment", string("unexpected")),
            (19, "chain", "type", string("filter")),
        ] {
            let mut bad = j.clone();
            row(&mut rows(&mut bad)[i], k).insert(field.into(), value);
            assert!(verify(&p, &bad).is_err(), "changed {i}/{field}");
        }
    }
}
