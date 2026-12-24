# Verified Xeo 0.14.0 strict manifest — December 2026

Experimental Linux x86-64 native console compiler. Strict stdout-only capability manifest, no general network or filesystem authority.

- Requires deny default, optional explicit console.stdout true, plus source import; unsupported policy fails closed. Immediate physical parent single-file association, reject farther ancestor policy, links/nonregular/malformed/oversized files; bounded exact snapshots, stable build filesystem assumed. Canonical effective policy and hash embedded in read-only ELF, raw source hash and exact executable hash reported. Editable sidecars cannot grant privilege.
- Locked Rust **76/76** tests passed, four new including 36 malformed policy cases, actual kernel seccomp approval/import matrix and syscall denial probes, canonical evidence and equivalent formatting reproduction, path and output clobber rejection and report tamper isolated.
- Independent **523/523** CLI cases, 481 prior plus 42 new strict policy and native evidence cases; historical manifest rejection now tests unsupported network rather than newly supported deny-only schema.
- Manifest demo **8,864 bytes** SHA-256 a3efbe58ee1a379e4165c8fdef1ce7548c150486d1e9da68e09f2eab339958de; effective canonical policy SHA-256 bb3e93f05bb4b1e62e7ca089da027cc7da4b7a250408d3768918029d2dac58a5, prints Manifest-authorized console. Legacy hello remains **8,640 bytes**, unchanged.

[Exact manifest semantics](../specification/capability-manifest.md). No full TOML, package capability model, hostname/destination enforcement, arbitrary filesystem policy, network opening or production audit. No formal proof or signature/attestation claim.
