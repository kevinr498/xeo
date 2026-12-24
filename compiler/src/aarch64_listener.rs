//! Closed native Linux AArch64 raw, one-shot, IPv4 loopback listener.
//! The checked IR carries only a literal port/payload and an empty entry;
//! no language code executes in this runtime.
use crate::ir::{Listener, Program};
use crate::types::Type;
use crate::diag::{Diagnostic, Result};
use std::fmt::Write;

pub const STATE_BYTES: u64 = 24;
pub const METADATA_MAGIC: [u8; 16] = [255, 0, 88, 69, 79, 45, 65, 54, 52, 45, 78, 69, 84, 0, 254, 1];

pub fn validate(p: &Program) -> Result<()> {
    let bad = || Diagnostic::new("TARGET-002", "only exact manifest-bound literal raw or HTTP one-shot IPv4 loopback listener is supported on Linux AArch64",0..0);
    let l=p.listener.as_ref().ok_or_else(bad)?;
    let site = !l.site_assets.is_empty();
    let invalid_content = if site {
        !l.http || !l.payload.is_empty() || l.asset_name.is_some()
            || !l.connection_budget.is_some_and(|n|(1..=16).contains(&n))
            || l.site_assets.len()!=3
            || l.site_assets.iter().zip([".html",".css",".js"]).zip(["text/html; charset=utf-8","text/css; charset=utf-8","text/javascript; charset=utf-8"]).enumerate().any(|(i,((asset,ext),mime))| {
                !crate::valid_asset_extension(&asset.name,ext)
                || asset.route != if i==0 {"/".to_owned()} else {format!("/{}",asset.name)}
                || asset.mime!=mime || asset.payload.is_empty() || asset.payload.len()>crate::MAX_ASSET_BYTES
            })
    } else {
        l.payload.is_empty()
        || (if let Some(name)=&l.asset_name {
            !l.http || !crate::valid_asset_name(name) || l.payload.len()>crate::MAX_ASSET_BYTES
        } else {l.payload.len()>1024})
        || l.connection_budget.is_some_and(|n| !l.http || l.asset_name.is_none() || !(1..=16).contains(&n))
    };
    if p.stdout || p.heap_transfer || p.heap_access || p.heap_vec || p.heap_pages.is_some() || !p.proofs.is_empty() || !p.error_types.is_empty()
        || p.main!=0 || p.functions.len()!=1 || l.port==0 || invalid_content {
        return Err(bad());
    }
    let f=&p.functions[0];
    if f.name!="main" || !f.args.is_empty() || f.result!=Type::Unit || !f.throws.is_empty()
        || f.requires.is_some() || f.locals!=0 || f.scratch!=0 || !f.arena_slots.is_empty()
        || !f.heap_slots.is_empty() || !f.body.is_empty() {return Err(bad());}
    Ok(())
}
pub fn sockaddr(port:u16)->[u8;16] {
    let [hi,lo]=port.to_be_bytes();
    [2,0,hi,lo,127,0,0,1,0,0,0,0,0,0,0,0]
}
// BPF data offsets are fixed by Linux seccomp_data little-endian ABI.
// Full 64-bit comparisons: each high half is zero, and each low half
// matches its immutable constant or static linker-resolved address.
#[derive(Clone)]
enum Word { Constant(u32), State, Timeout, Payload }
type Rule=(u16,u8,u8,Word);
fn rules(len:usize)->Vec<Rule>{
    use Word::*;
    const KILL:u32=0x80000000;
    const ALLOW:u32=0x7fff0000;
    let mut b=vec![(0x20,0,0,Constant(4)),(0x15,1,0,Constant(0xc00000b7)),
        (0x06,0,0,Constant(KILL)),(0x20,0,0,Constant(0))];
    let mut allow=|nr:u32,args:&[(usize,Word)]|{
        b.push((0x15,0,(6*args.len()+1) as u8,Constant(nr)));
        for (arg,val) in args {
            let off=16+8*(*arg as u32);
            b.extend([(0x20,0,0,Constant(off+4)),(0x15,1,0,Constant(0)),(0x06,0,0,Constant(KILL)),
                (0x20,0,0,Constant(off)),(0x15,1,0,val.clone()),(0x06,0,0,Constant(KILL))]);
        }
        b.push((0x06,0,0,Constant(ALLOW)));
    };
    allow(93,&[]);
    allow(73,&[(0,State),(1,Constant(1)),(2,Timeout),(3,Constant(0)),(4,Constant(0))]);
    allow(242,&[(0,Constant(3)),(1,Constant(0)),(2,Constant(0)),(3,Constant(0x80800))]);
    allow(206,&[(0,Constant(4)),(1,Payload),(2,Constant(len as u32)),(3,Constant(0x4000)),(4,Constant(0)),(5,Constant(0))]);
    b.push((0x06,0,0,Constant(KILL)));
    b
}
pub fn expected_filter_bytes(len:usize,state:u64,payload:u64)->Option<Vec<u8>> {
    if !(1..=1024).contains(&len) {return None}
    let timeout=u32::try_from(state.checked_add(8)?).ok()?;
    let state=u32::try_from(state).ok()?;
    let payload=u32::try_from(payload).ok()?;
    let mut out=Vec::new();
    for (code,jt,jf,word) in rules(len) {
        let k=match word {Word::Constant(n)=>n,Word::State=>state,Word::Timeout=>timeout,Word::Payload=>payload};
        out.extend_from_slice(&code.to_le_bytes());out.extend_from_slice(&[jt,jf]);out.extend_from_slice(&k.to_le_bytes());
    }
    Some(out)
}
fn bytes(out:&mut String,data:&[u8]){
    for chunk in data.chunks(32) {
        writeln!(out,"  .byte {}",chunk.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).unwrap();
    }
}
pub fn generate(l:&Listener)->String{
    let mut out=String::from(r#".section .text
.global _start
.type _start, %function
_start:
  mov x9, sp
  tst x9, #15
  b.ne .Lstartup_fail
  mov x0, #38
  mov x1, #1
  mov x2, xzr
  mov x3, xzr
  mov x4, xzr
  mov x8, #167
  svc #0
  cbnz x0, .Lstartup_fail
  // Query only; reject inherited READ_IMPLIES_EXEC or query failure.
  mov w0, #-1
  mov x8, #92
  svc #0
  tbnz x0, #63, .Lstartup_fail
  tbnz x0, #22, .Lstartup_fail
"#);
    for fd in 0..3 {
        writeln!(out,"  mov x0, #{fd}\n  mov x1, #1\n  mov x2, xzr\n  mov x8, #25\n  svc #0\n  tbnz x0, #63, .Lstartup_fail").unwrap();
    }
    out.push_str(r#"  mov x0, #3
  mov w1, #-1
  mov x2, xzr
  mov x8, #436
  svc #0
  cbnz x0, .Lstartup_fail
  mov x0, #2
  movz x1, #0x0801
  movk x1, #8, lsl #16
  mov x2, xzr
  mov x8, #198
  svc #0
  cmp x0, #3
  b.ne .Lstartup_fail
  mov x0, #3
  adrp x1, .Laddress
  add x1, x1, :lo12:.Laddress
  mov x2, #16
  mov x8, #200
  svc #0
  cbnz x0, .Lstartup_fail
  mov x0, #3
  mov x1, #1
  mov x8, #201
  svc #0
  cbnz x0, .Lstartup_fail
  adrp x9, .Llistener_state
  add x9, x9, :lo12:.Llistener_state
  mov w10, #3
  str w10, [x9]
  mov w10, #1
  strh w10, [x9, #4]
  strh wzr, [x9, #6]
  mov x10, #5
  str x10, [x9, #8]
  str xzr, [x9, #16]
  // No application code is admitted. Seal exact post-startup syscalls.
  mov x0, #22
  mov x1, #2
  adrp x2, .Lseccomp_program
  add x2, x2, :lo12:.Lseccomp_program
  mov x3, xzr
  mov x4, xzr
  mov x8, #167
  svc #0
  cbnz x0, .Lstartup_fail
.Llistener_sealed:
  adrp x0, .Llistener_state
  add x0, x0, :lo12:.Llistener_state
  mov x1, #1
  add x2, x0, #8
  mov x3, xzr
  mov x4, xzr
  mov x8, #73
  svc #0
  cmp x0, #1
  b.ne .Lwait_fail
  adrp x9, .Llistener_state
  add x9, x9, :lo12:.Llistener_state
  ldrh w10, [x9, #6]
  cmp w10, #1
  b.ne .Lwait_fail
  mov x0, #3
  mov x1, xzr
  mov x2, xzr
  movz x3, #0x0800
  movk x3, #8, lsl #16
  mov x8, #242
  svc #0
  cmp x0, #4
  b.ne .Lwait_fail
  mov x0, #4
  adrp x1, .Lpayload
  add x1, x1, :lo12:.Lpayload
"#);
    writeln!(out,"  mov x2, #{}\n  mov x3, #0x4000\n  mov x4, xzr\n  mov x5, xzr\n  mov x8, #206\n  svc #0\n  cmp x0, #{}\n  b.ne .Lsend_fail",l.payload.len(),l.payload.len()).unwrap();
    out.push_str(r#"  mov x0, xzr
  b .Lexit
.Lstartup_fail:
  mov x0, #125
  b .Lexit
.Lwait_fail:
  mov x0, #75
  b .Lexit
.Lsend_fail:
  mov x0, #74
.Lexit:
  mov x8, #93
  svc #0
  brk #0
.section .rodata
.balign 8
.Laddress:
"#);
    bytes(&mut out,&sockaddr(l.port));
    out.push_str(".balign 8\n.Lpayload:\n");
    bytes(&mut out,l.payload.as_bytes());
    out.push_str(".balign 8\n.Llistener_metadata:\n");
    bytes(&mut out,&METADATA_MAGIC);
    out.push_str("  .quad .Laddress, .Lpayload\n.balign 8\n.Lseccomp_filter:\n");
    let filter=rules(l.payload.len());
    for (code,jt,jf,k) in &filter {
        let k=match k {Word::Constant(n)=>n.to_string(),Word::State=>".Llistener_state".into(),Word::Timeout=>".Llistener_state + 8".into(),Word::Payload=>".Lpayload".into()};
        writeln!(out,"  .short {code}\n  .byte {jt}, {jf}\n  .long {k}").unwrap();
    }
    writeln!(out,".balign 8\n.Lseccomp_program:\n  .short {}\n  .zero 6\n  .quad .Lseccomp_filter",filter.len()).unwrap();
    out.push_str(".section .bss\n.balign 65536\n.Llistener_state:\n  .zero 24\n.section .note.GNU-stack, \"\", %progbits\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_listener_exact_ir_gate() {
        let m=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18080]\n").unwrap();
        let p=crate::check_with_manifest("import std.net fn main(){net.serve(18080,\"literal\")}",Some(&m)).unwrap();
        assert!(validate(&p).is_ok());
        for i in 0..12 {
            let mut q=p.clone();
            let l=q.listener.as_mut().unwrap();
            match i {
                0=>l.port=0,1=>l.payload.clear(),2=>l.payload="x".repeat(1025),3=>l.site_assets.push(crate::ir::SiteAsset{name:"a".into(),route:"/a".into(),mime:"text/plain",payload:"x".into()}),
                4=>l.connection_budget=Some(1),5=>l.asset_name=Some("a.html".into()),6=>q.stdout=true,
                7=>q.heap_pages=Some(1),8=>q.functions[0].locals=1,9=>q.functions[0].body.push(crate::ir::Stmt::Return(None)),
                10=>q.functions[0].arena_slots.push(0),11=>q.functions.push(q.functions[0].clone()),_=>unreachable!()
            }
            assert!(crate::aarch64::generate(&q).is_err());
        }
        assert!(expected_filter_bytes(0,0x420000,0x400000).is_none());
        assert!(expected_filter_bytes(1,u32::MAX as u64,0x400000).is_none());
        assert!(expected_filter_bytes(1,0x420000,u32::MAX as u64+1).is_none());
    }
}
