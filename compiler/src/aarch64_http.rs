//! Closed one-shot literal HTTP/1.1 loopback runtime; no application code.
use crate::{aarch64_listener as raw,ir::Listener};
use std::fmt::Write;
pub const STATE_BYTES:u64=6680;
pub const MANY_STATE_BYTES:u64=6688;
pub const SITE_STATE_BYTES:u64=6704;
pub const SITE_METADATA_MAGIC:[u8;16]=[255,0,88,69,79,45,65,54,52,45,83,73,84,69,254,1];
pub fn site_rows(l:&Listener)->Vec<(String,String)> {
    l.site_assets.iter().map(|a|(format!("GET {} HTTP/1.1\r\n",a.route),format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",a.mime,a.payload.len(),a.payload))).collect()
}
pub const MANY_METADATA_MAGIC:[u8;16]=[255,0,88,69,79,45,65,54,52,45,77,65,78,89,254,1];
pub const RECV_OFFSET:u64=4120;
pub const SEND_OFFSET:u64=4632;
pub const METADATA_MAGIC:[u8;16]=[255,0,88,69,79,45,65,54,52,45,72,84,84,80,254,1];
pub fn response(l:&Listener)->String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/{}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",if l.asset_name.is_some() {"html"} else {"plain"},l.payload.len(),l.payload)
}
const NAMES:[&[u8];6]=[b"GET / HTTP/1.1\r\n",b"host",b"user-agent",b"accept",b"connection",b"close"];
const LABELS:[&str;6]=[".Lhttp_request_line",".Lhttp_host_name",".Lhttp_user_agent",".Lhttp_accept_name",".Lhttp_connection",".Lhttp_close"];
pub fn grammar(port:u16)->Vec<u8>{
    let mut data=NAMES.concat();data.resize(56,0);
    for h in ["localhost".into(),"127.0.0.1".into(),format!("localhost:{port}"),format!("127.0.0.1:{port}")]{
        data.extend_from_slice(&(h.len() as u64).to_le_bytes());
        let mut slot=[0u8;16];slot[..h.len()].copy_from_slice(h.as_bytes());data.extend_from_slice(&slot);
    }
    data
}
#[derive(Clone)]
enum Word { C(u32),State,Timeout,Recv,Send }
type Rule=(u16,u8,u8,Word);
fn rules(many:bool)->Vec<Rule>{
    use Word::*;
    const K:u32=0x80000000;const A:u32=0x7fff0000;
    let mut b=vec![(0x20,0,0,C(4)),(0x15,1,0,C(0xc00000b7)),(0x06,0,0,C(K)),(0x20,0,0,C(0))];
    let mut allow=|nr:u32,args:&[(usize,Option<Word>)]|{
        let body=1+args.iter().map(|(_,x)|if x.is_some(){6}else{8}).sum::<usize>();
        b.push((0x15,0,body as u8,C(nr)));
        for (arg,val) in args{
            let off=16+8*(*arg as u32);
            b.extend([(0x20,0,0,C(off+4)),(0x15,1,0,C(0)),(0x06,0,0,C(K)),(0x20,0,0,C(off))]);
            if let Some(v)=val {b.extend([(0x15,1,0,v.clone()),(0x06,0,0,C(K))]);}
            else {b.extend([(0x15,0,1,C(0)),(0x06,0,0,C(K)),(0x25,0,1,C(2048)),(0x06,0,0,C(K))]);}
        }
        b.push((0x06,0,0,C(A)));
    };
    allow(93,&[]);
    allow(73,&[(0,Some(State)),(1,Some(C(1))),(2,Some(Timeout)),(3,Some(C(0))),(4,Some(C(0)))]);
    allow(242,&[(0,Some(C(3))),(1,Some(C(0))),(2,Some(C(0))),(3,Some(C(0x80800)))]);
    allow(207,&[(0,Some(C(4))),(1,Some(Recv)),(2,Some(C(512))),(3,Some(C(0))),(4,Some(C(0))),(5,Some(C(0)))]);
    allow(206,&[(0,Some(C(4))),(1,Some(Send)),(2,None),(3,Some(C(0x4000))),(4,Some(C(0))),(5,Some(C(0)))]);
    if many {allow(57,&[(0,Some(C(4)))]);}
    b.push((0x06,0,0,C(K)));b
}
pub fn expected_filter_bytes(state:u64)->Option<Vec<u8>>{
    expected_filter_bytes_for(state,false)
}
pub fn expected_filter_bytes_for(state:u64,many:bool)->Option<Vec<u8>>{
    let word=|off:u64|u32::try_from(state.checked_add(off)?).ok();
    let states=[word(0)?,word(8)?,word(RECV_OFFSET)?,word(SEND_OFFSET)?];
    let _=word((if many {MANY_STATE_BYTES}else{STATE_BYTES})-1)?;
    let mut out=vec![];
    for (code,jt,jf,k) in rules(many){
        let k=match k{Word::C(n)=>n,Word::State=>states[0],Word::Timeout=>states[1],Word::Recv=>states[2],Word::Send=>states[3]};
        out.extend_from_slice(&code.to_le_bytes());out.extend_from_slice(&[jt,jf]);out.extend_from_slice(&k.to_le_bytes());
    }
    Some(out)
}
fn bytes(out:&mut String,data:&[u8]){
    for c in data.chunks(32){writeln!(out,"  .byte {}",c.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")).unwrap();}
}
pub fn generate(l:&Listener)->String{
    // Identical trusted raw startup through filter installation. Only the
    // admitted HTTP branch selects a different closed runtime and policy.
    let raw=raw::generate(l);
    let (head,_)=raw.split_once(".Llistener_sealed:\n").expect("sealed raw startup");
    let mut out=head.to_owned();
    let response=response(l);
    let site=!l.site_assets.is_empty();
    writeln!(out,".set .Lhttp_site, {}",usize::from(site)).unwrap();
    writeln!(out,".set .Lhttp_response_len, {}",response.len()).unwrap();
    writeln!(out,".set .Lhttp_asset, {}",usize::from(l.asset_name.is_some() || site)).unwrap();
    let many=l.connection_budget.is_some();
    writeln!(out,".set .Lhttp_many, {}",usize::from(many)).unwrap();
    if let Some(budget)=l.connection_budget {writeln!(out,".set .Lhttp_budget, {budget}").unwrap();}
    out.push_str(include_str!("aarch64_http.S"));
    out.push_str(".section .rodata\n.balign 8\n.Laddress:\n");
    bytes(&mut out,&raw::sockaddr(l.port));
    if site {
        let rows=site_rows(l);
        for (i,(line,response)) in rows.iter().enumerate(){
            writeln!(out,".balign 8\n.Lsite_line{i}:").unwrap();bytes(&mut out,line.as_bytes());
            writeln!(out,".balign 8\n.Lsite_response{i}:").unwrap();bytes(&mut out,response.as_bytes());
        }
        out.push_str(".balign 8\n.Lpayload:\n");
        for (i,(line,response)) in rows.iter().enumerate(){writeln!(out,"  .quad .Lsite_line{i}, {}, .Lsite_response{i}, {}",line.len(),response.len()).unwrap();}
    } else {out.push_str(".balign 8\n.Lpayload:\n");bytes(&mut out,response.as_bytes());}
    out.push_str(".balign 8\n.Lhttp_grammar:\n");
    for (label,v) in LABELS.iter().zip(NAMES){writeln!(out,"{label}:").unwrap();bytes(&mut out,v);}
    out.push_str(".balign 8\n.Lhttp_host_table:\n");bytes(&mut out,&grammar(l.port)[56..]);
    out.push_str(".balign 8\n.Lhttp_metadata:\n");bytes(&mut out,if site{&SITE_METADATA_MAGIC}else if many{&MANY_METADATA_MAGIC}else{&METADATA_MAGIC});
    out.push_str("  .quad .Laddress, .Lpayload, .Lhttp_grammar\n");
    if let Some(budget)=l.connection_budget {writeln!(out,"  .quad {budget}").unwrap();}
    out.push_str(".balign 8\n.Lseccomp_filter:\n");
    let filter=rules(many);
    for (code,jt,jf,k) in &filter{
        let k=match k{Word::C(n)=>n.to_string(),Word::State=>".Llistener_state".into(),Word::Timeout=>".Llistener_state + 8".into(),Word::Recv=>".Lhttp_recv".into(),Word::Send=>".Lhttp_send_chunk".into()};
        writeln!(out,"  .short {code}\n  .byte {jt}, {jf}\n  .long {k}").unwrap();
    }
    writeln!(out,".balign 8\n.Lseccomp_program:\n  .short {}\n  .zero 6\n  .quad .Lseccomp_filter",filter.len()).unwrap();
    out.push_str(".section .bss\n.balign 65536\n.Llistener_state:\n  .zero 24\n.Lhttp_request:\n  .zero 4096\n.Lhttp_recv:\n  .zero 512\n.Lhttp_send_chunk:\n  .zero 2048\n");
    if site {out.push_str(".Lhttp_selected:\n  .zero 16\n");}
    if many {out.push_str(".Lhttp_remaining:\n  .zero 4\n.Lhttp_first_failure:\n  .zero 4\n");}
    out.push_str(".section .note.GNU-stack, \"\", %progbits\n");
    out
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn literal_http_closed_entry_and_grammar_evidence(){
        let m=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18081]\n").unwrap();
        let p=crate::check_with_manifest("import std.web fn main(){web.serve(18081,\"é\")}",Some(&m)).unwrap();
        let l=p.listener.as_ref().unwrap();
        assert!(l.http && crate::aarch64::validate(&p).is_ok());
        assert!(response(l).contains("Content-Length: 2\r\n"));
        assert_eq!(grammar(65535).len(),152);
        assert!(expected_filter_bytes(u32::MAX as u64-1).is_none());
        let a=crate::aarch64::generate(&p).unwrap();
        assert!(a.contains(".Lhttp_read:") && a.contains(".Lhttp_send:"));
        for mut q in [p.clone(),p.clone(),p.clone()] {
            q.listener.as_mut().unwrap().connection_budget=Some(1);
            assert!(crate::aarch64::generate(&q).is_err());
        }
    }
}

#[cfg(test)]
mod asset_tests{
    use super::*;
    #[test]
    fn single_asset_loader_is_bounded_and_never_called_for_invalid_inputs(){
        use std::cell::Cell;
        let m=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18082]\n").unwrap();
        let called=Cell::new(0);
        let loader=|name:&str|{called.set(called.get()+1);assert_eq!(name,"index.html");Ok("é\0".to_owned())};
        for src in [
            "import std.web fn main(){web.serveSite(18082,1,\"index.html\",\"../b.css\",\"c.js\")}",
            "import std.web fn main(){web.serveAsset(18083,\"index.html\")}",
            "import std.web fn main(){web.serveAsset(18082,\"../index.html\")}",
        ]{
            assert!(crate::check_aarch64_with_asset_loader(src,Some(&m),loader).is_err());
            assert_eq!(called.get(),0);
        }
        let p=crate::check_aarch64_with_asset_loader("import std.web fn main(){web.serveAsset(18082,\"index.html\")}",Some(&m),loader).unwrap();
        assert_eq!(called.get(),1);
        let l=p.listener.as_ref().unwrap();
        assert_eq!(response(l),"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 3\r\nConnection: close\r\n\r\né\0");
        assert!(crate::aarch64::validate(&p).is_ok());
        for i in 0..4 {
            let mut q=p.clone();let l=q.listener.as_mut().unwrap();
            match i {0=>l.http=false,1=>l.asset_name=Some("../index.html".into()),2=>l.payload="x".repeat(16385),3=>l.payload.clear(),_=>unreachable!()}
            assert!(crate::aarch64::generate(&q).is_err());
        }
    }
}

#[cfg(test)]
mod sequential_tests {
    #[test]
    fn sequential_asset_exact_budget_and_preloader_denial() {
        use std::cell::Cell;
        let m=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18083]\n").unwrap();
        let calls=Cell::new(0);
        let loader=|name:&str|{calls.set(calls.get()+1);assert_eq!(name,"index.html");Ok("asset".to_owned())};
        for source in [
            "import std.web fn main(){web.serveAssetMany(18083,\"index.html\",0)}",
            "import std.web fn main(){web.serveAssetMany(18083,\"index.html\",17)}",
            "import std.web fn main(){web.serveAssetMany(18083,\"index.html\",1+1)}",
            "import std.web fn main(){web.serveSite(18083,2,\"index.html\",\"a.css\",\"b.html\")}",
        ] {
            assert!(crate::check_aarch64_with_asset_loader(source,Some(&m),loader).is_err());
            assert_eq!(calls.get(),0);
        }
        for budget in [1,16]{
            let p=crate::check_aarch64_with_asset_loader(&format!("import std.web fn main(){{web.serveAssetMany(18083,\"index.html\",{budget})}}"),Some(&m),loader).unwrap();
            assert_eq!(p.listener.as_ref().unwrap().connection_budget,Some(budget));
            assert!(crate::aarch64::generate(&p).is_ok());
            for invalid in [0,17]{
                let mut q=p.clone();q.listener.as_mut().unwrap().connection_budget=Some(invalid);
                assert!(crate::aarch64::generate(&q).is_err());
            }
        }
        assert_eq!(calls.get(),2);
    }
}

#[cfg(test)]
mod site_tests {
    use super::*;
    #[test]
    fn exact_site_validation_and_preloader_rejection() {
        use std::cell::Cell;
        let m=crate::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18084]\n").unwrap();
        let calls=Cell::new(0);
        let loader=|name:&str|{calls.set(calls.get()+1);Ok(format!("{name}é\0"))};
        for args in ["18085,2,\"a.html\",\"b.css\",\"c.js\"","18084,0,\"a.html\",\"b.css\",\"c.js\"","18084,2,\"a.html\",\"b.css\",\"../c.js\"","18084,2,\"a.html\",\"b.css\",\"c.CSS\""] {
            assert!(crate::check_aarch64_with_asset_loader(&format!("import std.web fn main(){{web.serveSite({args})}}"),Some(&m),loader).is_err());
            assert_eq!(calls.get(),0);
        }
        let p=crate::check_aarch64_with_asset_loader("import std.web fn main(){web.serveSite(18084,16,\"a.html\",\"b.css\",\"c.js\")}",Some(&m),loader).unwrap();
        assert_eq!(calls.get(),3);
        let l=p.listener.as_ref().unwrap();
        assert_eq!(site_rows(l)[1],("GET /b.css HTTP/1.1\r\n".into(),"HTTP/1.1 200 OK\r\nContent-Type: text/css; charset=utf-8\r\nContent-Length: 8\r\nConnection: close\r\n\r\nb.cssé\0".into()));
        assert!(crate::aarch64::generate(&p).is_ok());
        for i in 0..12{
            let mut q=p.clone();let l=q.listener.as_mut().unwrap();
            match i {0=>l.http=false,1=>l.payload="x".into(),2=>l.asset_name=Some("a.html".into()),3=>l.connection_budget=None,4=>l.connection_budget=Some(17),5=>{l.site_assets.pop();},6=>l.site_assets.swap(0,1),7=>l.site_assets[1].route="/".into(),8=>l.site_assets[1].name="../b.css".into(),9=>l.site_assets[2].mime="text/html; charset=utf-8",10=>l.site_assets[2].payload.clear(),11=>l.site_assets[0].payload="x".repeat(16385),_=>unreachable!()}
            assert!(crate::aarch64::generate(&q).is_err(),"forged site {i}");
        }
    }
}
