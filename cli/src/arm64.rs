//! Host-side, explicitly selected Linux little-endian AArch64 build path.
//! Keep the legacy x86 linker and evidence path unchanged. Cross-build only on
//! Linux x86_64; execution never automatically invokes an emulator.
use std::{fs, path::Path, process::Command};

pub(crate) const fn native_host() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_endian = "little"
    ))
}
pub(crate) const fn x86_host() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        target_endian = "little"
    ))
}

pub(crate) fn link(
    assembly: &Path,
    object: &Path,
    exe: &Path,
    stdout: bool,
    arena: bool,
    heap: Option<u8>,
    gc: Option<u8>,
    gc_layout: Option<&xeo_compiler::ir::GcLayout>,
    listener: Option<&xeo_compiler::ir::Listener>,
    manifest_evidence:Option<&[u8]>,
    asset_evidence:Option<&[u8]>,
    site_evidence:&[Vec<u8>],
    proof_evidence:Option<&[u8]>,
) -> Result<(), String> {
    let (assembler, linker) = if native_host() {
        ("as", "ld")
    } else if x86_host() {
        ("aarch64-linux-gnu-as", "aarch64-linux-gnu-ld")
    } else {
        return Err(
            "error[TARGET-001]: ARM64 builds require little-endian Linux x86_64 or AArch64 host"
                .into(),
        );
    };
    super::tool(
        Command::new(assembler).arg("-o").arg(object).arg(assembly),
        "GNU AArch64 assembler (no fallback)",
    )?;
    let mut ld = Command::new(linker);
    ld.args([
        "-m",
        "aarch64linux",
        "--build-id=none",
        "-static",
        "-z",
        "noexecstack",
    ]);
    if arena || heap.is_some() || gc.is_some() || listener.is_some() {
        // The zero-file-byte BSS must start on a boundary valid on every
        // admitted 4K/16K/64K ARM kernel. Pure-console command is unchanged.
        ld.args(["-z", "max-page-size=0x10000"]);
    }
    super::tool(
        ld.args(["-s", "-o"]).arg(exe).arg(object),
        "GNU AArch64 linker (no fallback)",
    )?;
    let bytes = fs::read(exe).map_err(|e| e.to_string())?;
    if let Some(l)=listener {
        if arena || heap.is_some() || gc.is_some() || stdout { return Err("error[BUILD-004]: mixed ARM raw listener state".into()); }
        let state=validate_elf_region(&bytes,Some(if !l.site_assets.is_empty(){xeo_compiler::aarch64_http::SITE_STATE_BYTES} else if l.connection_budget.is_some(){xeo_compiler::aarch64_http::MANY_STATE_BYTES} else if l.http {xeo_compiler::aarch64_http::STATE_BYTES} else {xeo_compiler::aarch64_listener::STATE_BYTES}))?
            .ok_or("error[BUILD-004]: missing ARM listener state")?;
        validate_listener_evidence(&bytes,l,state)?;
        if l.asset_name.is_some() {
            validate_asset_readonly_evidence(&bytes,manifest_evidence,asset_evidence)?;
        }
        if !l.site_assets.is_empty(){
            if site_evidence.len()!=4 {return Err("error[BUILD-004]: incomplete ARM site evidence".into());}
            for record in site_evidence {validate_asset_readonly_evidence(&bytes,manifest_evidence,Some(record))?;}
        }
        Ok(())
    } else {
        if let Some(pages)=gc{
            if arena || heap.is_some() || proof_evidence.is_some(){return Err("error[BUILD-004]: mixed ARM graph state".into());}
            let state=validate_elf_region(&bytes,Some(xeo_compiler::aarch64_gc::STATE_BYTES))?.ok_or("error[BUILD-004]: missing GC state")?;
            if let Some(layout)=gc_layout{validate_typed_gc_evidence(&bytes,state,pages,layout)?;}else{validate_gc_evidence(&bytes,state,pages)?;}
            validate_finite_readonly_evidence(&bytes,manifest_evidence.ok_or("error[BUILD-004]: missing GC manifest evidence")?)?;
        }else if let Some(pages)=heap {
            if arena || proof_evidence.is_some(){return Err("error[BUILD-004]: mixed ARM heap state".into());}
            let state=validate_elf_region(&bytes,Some(xeo_compiler::aarch64::HEAP_BASE_BYTES))?
                .ok_or("error[BUILD-004]: missing heap base slot")?;
            validate_heap_evidence(&bytes,state,pages)?;
            validate_finite_readonly_evidence(&bytes,manifest_evidence.ok_or("error[BUILD-004]: missing heap manifest evidence")?)?;
        }else{validate_elf_bytes(&bytes, arena)?;}
        validate_embedded_policy(&bytes, stdout)?;
        if let Some(proof)=proof_evidence {
            validate_finite_readonly_evidence(&bytes,proof)?;
            if let Some(manifest)=manifest_evidence { validate_finite_readonly_evidence(&bytes,manifest)?; }
        }
        Ok(())
    }
}

/// Only ET_EXEC, ELF64 LE EM_AARCH64, actual entry within an executable
/// non-writable load segment, no interpreter or dynamic segment, no W+X,
/// explicit non-executable GNU_STACK. Validate program-header ranges before
/// indexing. This checks the output, not an assumption about executable names.
fn validate_elf_bytes(b: &[u8], arena: bool) -> Result<(), String> {
    validate_elf_region(b,arena.then_some(xeo_compiler::aarch64::ARENA_BYTES as u64)).map(|_|())
}
fn validate_elf_region(b: &[u8], writable_bytes:Option<u64>) -> Result<Option<u64>, String> {
    let arena = writable_bytes.is_some();
    fn bad() -> String {
        "error[BUILD-004]: generated image is not a valid static little-endian AArch64 ELF".into()
    }
    fn get16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
    }
    fn get32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }
    fn get64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    }
    if b.len() < 64
        || &b[..7] != b"\x7fELF\x02\x01\x01"
        || get16(b, 16) != 2
        || get16(b, 18) != 183
        || get32(b, 20) != 1
        || get16(b, 52) != 64
        || get16(b, 54) != 56
    {
        return Err(bad());
    }
    let entry = get64(b, 24);
    let phoff = usize::try_from(get64(b, 32)).map_err(|_| bad())?;
    let n = usize::from(get16(b, 56));
    if n == 0
        || phoff < 64
        || entry & 3 != 0
        || phoff
            .checked_add(n.checked_mul(56).ok_or_else(bad)?)
            .ok_or_else(bad)?
            > b.len()
    {
        return Err(bad());
    }
    let mut real_entry = false;
    let mut stack = false;
    let mut loads: Vec<(u64, u64)> = Vec::new();
    const PAGE: u64 = 65536;
    let mut arena_region = None;
    for j in 0..n {
        let off = phoff + 56 * j;
        let kind = get32(b, off);
        let flags = get32(b, off + 4);
        let fileoff = get64(b, off + 8);
        let vaddr = get64(b, off + 16);
        let filesz = get64(b, off + 32);
        let memsz = get64(b, off + 40);
        if kind == 2 || kind == 3 {
            return Err(bad()); // PT_DYNAMIC, PT_INTERP
        }
        if kind == 0x6474e551 {
            if stack || flags & 1 != 0 {
                return Err(bad());
            }
            stack = true;
        }
        if arena && kind != 1 && kind != 0x6474e551 {
            return Err(bad()); // no additional loader behavior in arena profile
        }
        if kind == 1 {
            if filesz > memsz || fileoff.checked_add(filesz).ok_or_else(bad)? > b.len() as u64 {
                return Err(bad());
            }
            if flags & 2 != 0 {
                // A single zero-initialized logical arena, beginning at a
                // whole 64KiB page to avoid mapping a partial file page.
                // No writable LOAD at all for pure immutable console.
                if !arena
                    || arena_region.is_some()
                    || flags != 6
                    || filesz != 0
                    || Some(memsz) != writable_bytes
                    || vaddr % PAGE != 0
                    || fileoff % PAGE != 0
                    || get64(b, off + 48) != PAGE
                {
                    return Err(bad());
                }
                arena_region = Some((vaddr, memsz));
            }
            if arena
                && (flags & !7 != 0
                    || flags & 4 == 0
                    || get64(b, off + 48) != PAGE
                    || fileoff % PAGE != vaddr % PAGE)
            {
                return Err(bad());
            }
            // Entry must designate aligned, file-backed executable bytes,
            // not BSS or an unrelated memory-only region.
            let file_end = vaddr.checked_add(filesz).ok_or_else(bad)?;
            let mem_end = vaddr.checked_add(memsz).ok_or_else(bad)?;
            if memsz != 0 {
                let (start, end) = if arena {
                    // Conservative page-rounded virtual separation for
                    // 4K,16K,64K kernels; no writable/executable page alias.
                    (
                        vaddr & !(PAGE - 1),
                        mem_end.checked_add(PAGE - 1).ok_or_else(bad)? & !(PAGE - 1),
                    )
                } else {
                    (vaddr, mem_end)
                };
                if loads.iter().any(|&(a, z)| start < z && a < end) {
                    return Err(bad());
                }
                loads.push((start, end));
            }
            if flags & 1 != 0 && entry >= vaddr && entry.checked_add(4).ok_or_else(bad)? <= file_end
            {
                real_entry = true;
            }
        }
    }
    if !stack || !real_entry || arena_region.is_some() != arena {
        return Err(bad());
    }
    if let Some((va, size)) = arena_region {
        // Confirm the sole allocated+writable section is exactly the same
        // NOBITS region. Section table is supplementary evidence; LOAD
        // validation above is authoritative for the kernel image.
        let shoff = usize::try_from(get64(b, 40)).map_err(|_| bad())?;
        let shnum = usize::from(get16(b, 60));
        if get16(b, 58) != 64
            || shoff < 64
            || shnum == 0
            || shoff
                .checked_add(shnum.checked_mul(64).ok_or_else(bad)?)
                .ok_or_else(bad)?
                > b.len()
        {
            return Err(bad());
        }
        let mut found = 0;
        for i in 0..shnum {
            let h = shoff + i * 64;
            let flags = get64(b, h + 8);
            if flags & 3 == 3 {
                if flags != 3
                    || get32(b, h + 4) != 8
                    || get64(b, h + 16) != va
                    || get64(b, h + 32) != size
                    || get64(b, h + 48) != PAGE
                {
                    return Err(bad());
                }
                found += 1;
            }
        }
        if found != 1 {
            return Err(bad());
        }
    }
    Ok(arena_region.map(|(va,_)|va))
}

/// Confirm the exact filter and its native sock_fprog descriptor are actually
/// loaded into a non-writable segment, and the pointer resolves to the filter.
/// Called only after the architecture/program-header validation succeeded.
fn validate_embedded_policy(b: &[u8], stdout: bool) -> Result<(), String> {
    validate_filter_bytes(b,&xeo_compiler::aarch64::expected_filter_bytes(stdout))
}
fn validate_filter_bytes(b: &[u8], filter:&[u8]) -> Result<(), String> {
    let bad = || {
        "error[BUILD-004]: exact AArch64 seccomp filter or read-only sock_fprog missing from executable".to_owned()
    };
    let get64 = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
    let phoff = get64(32) as usize;
    let n = u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    let mut matches = 0;
    for j in 0..n {
        let h = phoff + 56 * j;
        let kind = u32::from_le_bytes(b[h..h + 4].try_into().unwrap());
        let flags = u32::from_le_bytes(b[h + 4..h + 8].try_into().unwrap());
        if kind != 1 || flags & 2 != 0 || flags & 4 == 0 {
            continue;
        }
        let file_start = get64(h + 8) as usize;
        let len = get64(h + 32) as usize;
        let va = get64(h + 16);
        let segment = &b[file_start..file_start + len];
        for (i, candidate) in segment.windows(filter.len() + 16).enumerate() {
            if &candidate[..filter.len()] != filter {
                continue;
            }
            let descriptor = &candidate[filter.len()..];
            let length = u16::from_le_bytes(descriptor[..2].try_into().unwrap());
            let pointer = u64::from_le_bytes(descriptor[8..16].try_into().unwrap());
            let filter_va = va.checked_add(i as u64).ok_or_else(bad)?;
            if length as usize == filter.len() / 8
                && descriptor[2..8] == [0; 6]
                && pointer == filter_va
                && pointer % 8 == 0
            {
                matches += 1;
            }
        }
    }
    if matches != 1 {
        return Err(bad());
    }
    Ok(())
}

fn validate_listener_evidence(b:&[u8], l:&xeo_compiler::ir::Listener,state:u64)->Result<(),String>{
    use xeo_compiler::{aarch64_listener as net,aarch64_http as http};
    let many=l.connection_budget.is_some();
    let site=!l.site_assets.is_empty();
    let magic=if site {http::SITE_METADATA_MAGIC}else if many {http::MANY_METADATA_MAGIC}else if l.http {http::METADATA_MAGIC}else{net::METADATA_MAGIC};
    let width=if many{48}else if l.http{40}else{32};
    let bad=||"error[BUILD-004]: exact ARM listener metadata, endpoint, payload, grammar or filter is invalid".to_owned();
    let get64=|off:usize|u64::from_le_bytes(b[off..off+8].try_into().unwrap());
    let phoff=get64(32) as usize;
    let count=u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    let mut segments=Vec::new();
    let mut metadata=None;
    for j in 0..count {
        let h=phoff+56*j;
        let kind=u32::from_le_bytes(b[h..h+4].try_into().unwrap());
        let flags=u32::from_le_bytes(b[h+4..h+8].try_into().unwrap());
        if kind!=1 || flags&2!=0 || flags&4==0 {continue;}
        let start=get64(h+8) as usize;let size=get64(h+32) as usize;let va=get64(h+16);
        let bytes=&b[start..start+size];
        segments.push((va,bytes));
        for (i,candidate) in bytes.windows(width).enumerate() {
            if candidate[..16]!=magic {continue;}
            if metadata.is_some() || (va.checked_add(i as u64).ok_or_else(bad)? & 7)!=0 {return Err(bad());}
            let address=u64::from_le_bytes(candidate[16..24].try_into().unwrap());
            let payload=u64::from_le_bytes(candidate[24..32].try_into().unwrap());
            let grammar=if l.http{Some(u64::from_le_bytes(candidate[32..40].try_into().unwrap()))}else{None};
            if let Some(budget)=l.connection_budget {
                if u64::from_le_bytes(candidate[40..48].try_into().unwrap())!=u64::from(budget) || !(1..=16).contains(&budget){return Err(bad());}
            }
            metadata=Some((address,payload,grammar));
        }
    }
    let (address,payload,grammar)=metadata.ok_or_else(bad)?;
    let read=|ptr:u64,len:usize|->Option<&[u8]>{
        let mut result=None;
        for (va,bytes) in &segments {
            if let Some(off)=ptr.checked_sub(*va).and_then(|v|usize::try_from(v).ok()) {
                if let Some(slice)=off.checked_add(len).and_then(|end|bytes.get(off..end)) {
                    if result.is_some(){return None;}
                    result=Some(slice);
                }
            }
        }
        result
    };
    if address&7!=0 || payload&7!=0 || read(address,16)!=Some(net::sockaddr(l.port).as_slice()) {return Err(bad());}
    let filter=if l.http{
        let response=http::response(l);
        let expected=http::grammar(l.port);
        let grammar=grammar.ok_or_else(bad)?;
        if grammar&7!=0 || read(grammar,expected.len())!=Some(expected.as_slice()) {return Err(bad());}
        if site {
            let table=read(payload,96).ok_or_else(bad)?;
            for (row,(line,response)) in table.chunks_exact(32).zip(http::site_rows(l)){
                let word=|n:usize|u64::from_le_bytes(row[n..n+8].try_into().unwrap());
                if word(0)&7!=0 || word(16)&7!=0 || word(8)!=line.len() as u64 || word(24)!=response.len() as u64
                    || read(word(0),line.len())!=Some(line.as_bytes())
                    || read(word(16),response.len())!=Some(response.as_bytes()) {return Err(bad());}
            }
        } else if read(payload,response.len())!=Some(response.as_bytes()) {return Err(bad());}
        http::expected_filter_bytes_for(state,many).ok_or_else(bad)?
    }else{
        if read(payload,l.payload.len())!=Some(l.payload.as_bytes()) {return Err(bad());}
        net::expected_filter_bytes(l.payload.len(),state,payload).ok_or_else(bad)?
    };
    validate_filter_bytes(b,&filter)
}

// The checked listener response binds the entire original asset payload;
// additionally require both source-derived evidence records to be loaded
// immutable bytes, not merely present in an unallocated ELF tail.
fn validate_asset_readonly_evidence(b:&[u8],manifest:Option<&[u8]>,asset:Option<&[u8]>)->Result<(),String>{
    let bad=||"error[BUILD-004]: immutable ARM asset or manifest evidence missing from loaded image".to_owned();
    let records=[manifest.ok_or_else(bad)?,asset.ok_or_else(bad)?];
    let get64=|off:usize|u64::from_le_bytes(b[off..off+8].try_into().unwrap());
    let phoff=get64(32) as usize;
    let n=u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    for record in records {
        if record.is_empty(){return Err(bad());}
        let mut found=false;
        for j in 0..n{
            let h=phoff+j*56;
            let kind=u32::from_le_bytes(b[h..h+4].try_into().unwrap());
            let fl=u32::from_le_bytes(b[h+4..h+8].try_into().unwrap());
            if kind!=1 || fl&2!=0 || fl&4==0{continue;}
            let off=get64(h+8) as usize;let size=get64(h+32) as usize;
            if b[off..off+size].windows(record.len()).any(|v|v==record){found=true;break;}
        }
        if !found{return Err(bad());}
    }
    Ok(())
}
// The ELF shape/segment bounds are checked before calling this routine.
fn validate_finite_readonly_evidence(b:&[u8],record:&[u8])->Result<(),String>{
    let bad=||"error[BUILD-004]: finite proof or effective manifest evidence must exist exactly once in loaded immutable bytes".to_owned();
    if record.is_empty(){return Err(bad());}
    let get64=|off:usize|u64::from_le_bytes(b[off..off+8].try_into().unwrap());
    let phoff=get64(32) as usize;let n=u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    let mut found=0;
    for j in 0..n {
        let h=phoff+j*56;
        let kind=u32::from_le_bytes(b[h..h+4].try_into().unwrap());
        let flags=u32::from_le_bytes(b[h+4..h+8].try_into().unwrap());
        if kind!=1 || flags&2!=0 || flags&4==0 {continue;}
        let off=get64(h+8) as usize;let size=get64(h+32) as usize;
        found+=b[off..off+size].windows(record.len()).filter(|w|*w==record).count();
    }
    if found!=1{return Err(bad());}Ok(())
}
fn validate_heap_evidence(b:&[u8],state:u64,pages:u8)->Result<(),String>{
    let bad=||"error[BUILD-004]: exact ARM heap base/budget metadata invalid".to_owned();
    if !(1..=16).contains(&pages){return Err(bad());}
    let mut record=xeo_compiler::aarch64::HEAP_METADATA_MAGIC.to_vec();
    record.extend_from_slice(&state.to_le_bytes());record.extend_from_slice(&u64::from(pages).to_le_bytes());
    validate_finite_readonly_evidence(b,&record).map_err(|_|bad())?;
    // Reject an extra metadata marker even with different base or page count.
    validate_finite_readonly_evidence(b,&xeo_compiler::aarch64::HEAP_METADATA_MAGIC).map_err(|_|bad())
}
fn validate_gc_evidence(b:&[u8],state:u64,pages:u8)->Result<(),String>{
    let bad=||"error[BUILD-004]: invalid exact ARM GC metadata".to_owned();
    if !(1..=16).contains(&pages){return Err(bad());}
    let mut record=xeo_compiler::aarch64_gc::METADATA_MAGIC.to_vec();
    record.extend_from_slice(&state.to_le_bytes());
    record.extend_from_slice(&state.checked_add(8).ok_or_else(bad)?.to_le_bytes());
    record.extend_from_slice(&u64::from(pages).to_le_bytes());
    record.extend_from_slice(&(u64::from(pages)*64).to_le_bytes());
    validate_finite_readonly_evidence(b,&record).map_err(|_|bad())?;
    validate_finite_readonly_evidence(b,&xeo_compiler::aarch64_gc::METADATA_MAGIC).map_err(|_|bad())
}
fn validate_typed_gc_evidence(b:&[u8],state:u64,pages:u8,layout:&xeo_compiler::ir::GcLayout)->Result<(),String>{
    let bad=||"error[BUILD-004]: invalid exact ARM typed GC metadata".to_owned();
    if !(1..=16).contains(&pages)||!(1..=16).contains(&layout.types.len()){return Err(bad());}
    let marker=&xeo_compiler::aarch64_gc::TYPED_METADATA_MAGIC;
    validate_finite_readonly_evidence(b,marker).map_err(|_|bad())?;
    let get64=|off:usize|u64::from_le_bytes(b[off..off+8].try_into().unwrap());
    let phoff=get64(32) as usize;let n=u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    // Called only after strict ELF preflight verified each program header.
    for j in 0..n{
        let h=phoff+j*56;let kind=u32::from_le_bytes(b[h..h+4].try_into().unwrap());
        let flags=u32::from_le_bytes(b[h+4..h+8].try_into().unwrap());
        if kind!=1||flags&2!=0||flags&4==0{continue;}
        let off=get64(h+8) as usize;let va=get64(h+16);let size=get64(h+32) as usize;
        let data=&b[off..off+size];
        if let Some(pos)=data.windows(marker.len()).position(|w|w==marker){
            let addr=va.checked_add(pos as u64).ok_or_else(bad)?;
            let root_types=addr.checked_add(72).ok_or_else(bad)?;
            let descriptors=root_types.checked_add(64).ok_or_else(bad)?;
            let mut expected=marker.to_vec();
            for value in [state,state.checked_add(8).ok_or_else(bad)?,u64::from(pages),u64::from(pages)*64,root_types,descriptors,layout.types.len() as u64]{expected.extend_from_slice(&value.to_le_bytes());}
            expected.extend_from_slice(&layout.roots);
            expected.push(0);
            for (_,p) in &layout.types{expected.push(xeo_compiler::aarch64_gc::descriptor(*p).ok_or_else(bad)?);}
            return if data.get(pos..pos+expected.len())==Some(expected.as_slice()){Ok(())}else{Err(bad())};
        }
    }
    Err(bad())
}
pub(crate) fn typed_gc_security(report:String,layout:&xeo_compiler::ir::GcLayout)->String{
    let types=layout.types.iter().map(|(n,p)|format!("{{\"name\":\"{n}\",\"representation\":\"{p}\"}}")).collect::<Vec<_>>().join(",");
    let roots=layout.roots.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    report.replace("console-managed-graph-v1","console-typed-managed-graph-v1")
      .replace("  \"startup_failure_exit\":",&format!("  \"gc_type_table\": [{types}],\n  \"gc_root_type_ids\": [{roots}],\n  \"startup_failure_exit\":"))
      .replace("Experimental isolated managed graph main-only","Experimental isolated typed homogeneous managed graph main-only")
}
pub(crate) fn typed_gc_verification(report:String)->String{
    report.replace("exact immutable GC base, root table and budget metadata","exact immutable GC base, root table, typed layout and budget metadata")
      .replace("checked graph generation, edge and occupancy","checked graph generation, exact homogeneous edge/root tags, canonical Bool/integer payload and occupancy")
}
pub(crate) fn gc_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,stdout:bool,pages:u8)->String{
    security_report(sha,mode,approved_json,raw_hash_json,canonical_hash_json,embedded,stdout,false,false,false)
      .replace("console-bootstrap","console-managed-graph-v1")
      .replace("  \"startup_failure_exit\":",&format!("  \"manifest_gc_pages_approved\": {pages},\n  \"gc_pages_effective\": {pages},\n  \"gc_mapping_bytes\": {},\n  \"gc_node_capacity\": {},\n  \"gc_block_bytes\": 64,\n  \"gc_root_slots\": 64,\n  \"gc_state_bss_bytes\": 520,\n  \"gc_mapping_executable\": false,\n  \"gc_invalid_handle_exit\": 99,\n  \"gc_exhausted_exit\": 100,\n  \"startup_failure_exit\":",usize::from(pages)*4096,usize::from(pages)*64))
      .replace("Experimental immutable-value console subset only; no listener, database, escaping or local references, arena, heap, exception or contract backend","Experimental isolated managed graph main-only; one checked anonymous private RW nonexec logical mapping; kernel may round native page size; no post-startup VM calls, no general GC or heap, references, affine owners, exception, proof, listener or database")
}
pub(crate) fn gc_verification(sha:&str)->String{
    verification_report(sha,false,false,false)
      .replace("static_ELF_architecture_and_segment_validation","static_ELF_architecture_and_segment_validation\", \"sealed graph intrinsic signatures and exact lexical root masks and literal slots\", \"exact immutable GC base, root table and budget metadata")
      .replace("seccomp startup success\"]","seccomp startup success\", \"startup NX personality and exact bounded mapping\", \"checked graph generation, edge and occupancy\", \"bounded root tracing, fixed point and zero-on-sweep\"]")
}
pub(crate) fn gc_provenance(sha:&str,source_hash:&str,mode:&str,raw_hash_json:&str,canonical_hash_json:&str,pages:u8)->String{
    provenance(sha,source_hash,mode,raw_hash_json,canonical_hash_json)
      .replace("  \"compiler_version\":",&format!("  \"gc_pages_effective\": {pages},\n  \"compiler_version\":"))
}
pub(crate) fn local_loan_security(report:String,exceptions:bool,finally:bool)->String{
    let (old,new)=if finally{("console-finally-v1","console-local-loans-finally-v1")}else if exceptions{("console-exceptions-v1","console-local-loans-exceptions-v1")}else{("console-bootstrap","console-local-loans-v1")};
    report.replace(old,new)
      .replace("  \"outbound\":","  \"inferred_local_loans\": true,\n  \"local_loan_limit_per_function\": 64,\n  \"outbound\":")
      .replace("Experimental immutable-value console subset only; no listener, database, escaping or local references, arena, heap, exception or contract backend","Experimental bounded nonescaping inferred local stack loans and call-scoped reference parameters; no heap, arena, affine owners, general lifetime inference, listener, database or contract backend")
      .replace("Experimental copy-only typed exceptions and finally; no ownership, reference, arena, heap or resource unwinding; fatal traps and divergence do not promise cleanup; no network, database or contract backend","Experimental bounded nonescaping inferred local stack loans with typed exceptions and finally; no reference parameters in exception-enabled source, affine ownership, arena, heap or general resource unwinding; fatal traps and divergence do not promise cleanup; no network, database or contract backend")
      .replace("Experimental copy-only typed exceptions console subset; no finally, ownership, reference, arena, heap or resource unwinding; no network, database or contract backend","Experimental bounded nonescaping inferred local stack loans with typed exceptions; no reference parameters in exception-enabled source, affine ownership, arena, heap or general resource unwinding; no network, database or contract backend")
}
pub(crate) fn local_loan_verification(report:String)->String{
    report.replace("static_ELF_architecture_and_segment_validation\"]", "static_ELF_architecture_and_segment_validation\", \"exact local loan root and immutable reference slot registration\", \"bounded shared typed IR loan liveness replay\"]")
      .replace("unsupported array forms and local/escaping references","unsupported array forms, escaping references and general lifetime inference")
      .replace("owner, arena, heap and reference interaction","owner, arena, heap and reference parameter interaction in exception-enabled source")
}
pub(crate) fn heap_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,stdout:bool,pages:u8)->String{
    security_report(sha,mode,approved_json,raw_hash_json,canonical_hash_json,embedded,stdout,false,false,false)
      .replace("console-bootstrap","console-owned-heap-v1")
      .replace("  \"startup_failure_exit\":",&format!("  \"manifest_heap_pages_approved\": {pages},\n  \"heap_pages_effective\": {pages},\n  \"heap_mapping_bytes\": {},\n  \"heap_live_block_capacity\": {},\n  \"heap_block_bytes\": 1024,\n  \"heap_payload_max_qwords\": 64,\n  \"heap_mapping_executable\": false,\n  \"heap_base_bss_bytes\": 8,\n  \"heap_invalid_handle_exit\": 97,\n  \"heap_exhausted_exit\": 98,\n  \"startup_failure_exit\":",usize::from(pages)*4096,usize::from(pages)*4))
      .replace("Experimental immutable-value console subset only; no listener, database, escaping or local references, arena, heap, exception or contract backend","Experimental bounded owned heap only; one exact initial anonymous private RW nonexec mapping; logical 4KiB budget, kernel may round mapping to native page size; no post-startup mapping calls, general allocator, other owners, references, arena, GC, exceptions, proof, listener or database")
}
pub(crate) fn heap_verification(sha:&str)->String{
    verification_report(sha,false,false,false)
      .replace("static_ELF_architecture_and_segment_validation","static_ELF_architecture_and_segment_validation\", \"exact heap owner slot metadata and manifest budget, checked immutable base/budget descriptor")
      .replace("seccomp startup success\"]","seccomp startup success\", \"startup personality query rejects READ_IMPLIES_EXEC and failure, one exact anonymous RW nonexec mapping\", \"generation and checked block index/occupancy and exact payload width\", \"full payload clearing before reuse, affine move and deterministic normal scope cleanup\"]")
      .replace("arena and heap owners","arena, other owners and references")
}
pub(crate) fn heap_provenance(sha:&str,source_hash:&str,mode:&str,raw_hash_json:&str,canonical_hash_json:&str,pages:u8)->String{
    provenance(sha,source_hash,mode,raw_hash_json,canonical_hash_json)
      .replace("  \"compiler_version\":",&format!("  \"heap_pages_effective\": {pages},\n  \"compiler_version\":"))
}
pub(crate) fn heap_transfer_security(report:String)->String{
    report.replace("console-owned-heap-v1","console-owned-heap-transfer-v1")
      .replace("  \"outbound\":","  \"heap_affine_function_transfer\": true,\n  \"outbound\":")
      .replace("Experimental bounded owned heap only;","Experimental bounded owned heap with concrete affine by-value function transfer and deterministic ordinary cleanup;")
}
pub(crate) fn heap_transfer_verification(report:String)->String{
    report.replace("deterministic normal scope cleanup\"]","deterministic normal scope cleanup\", \"exact owning signature and argument type, affine caller move and callee owner slot registration\", \"preserve moved result across reverse ordinary cleanup\"]")
}
pub(crate) fn heap_access_security(report:String)->String{
    report.replace("console-owned-heap-transfer-v1","console-owned-heap-access-v1")
      .replace("console-owned-heap-v1","console-owned-heap-access-v1")
      .replace("  \"outbound\":","  \"heap_copy_peek_whole_replace\": true,\n  \"outbound\":")
      .replace("Experimental bounded owned heap","Experimental bounded copy-peek and whole-payload replace owned heap")
}
pub(crate) fn heap_access_verification(report:String)->String{
    report.replace("deterministic normal scope cleanup\"","deterministic normal scope cleanup\", \"exact typed nonconsuming copied payload and live target check before/after RHS\", \"full payload clearing before exact in-place replacement, same generation and occupancy\"")
}
pub(crate) fn heap_vector_security(report:String)->String{
    report.replace("console-owned-heap-transfer-v1","console-owned-heap-vector-v1")
      .replace("console-owned-heap-access-v1","console-owned-heap-vector-v1")
      .replace("console-owned-heap-v1","console-owned-heap-vector-v1")
      .replace("  \"outbound\":","  \"heap_vector_max_capacity\": 61,\n  \"heap_vector_bounds_exit\": 101,\n  \"heap_vector_reallocates\": false,\n  \"outbound\":")
      .replace("Experimental bounded","Experimental fixed-capacity scalar vector and bounded")
}
pub(crate) fn heap_vector_verification(report:String)->String{
    report.replace("deterministic normal scope cleanup\"","deterministic normal scope cleanup\", \"exact vector root, descriptor, operand type and live target checks\", \"generation, marker, fixed capacity, initialized length, exact occupied width and unsigned bounds\", \"canonical scalar read/write, clear popped element before lowering length; no reallocation\"")
}
// The exceptional heap profile has identical syscall and mapping authority;
// distinguish its actual cleanup checks without changing ordinary heap evidence.
pub(crate) fn exceptional_heap_security(report:String,finally:bool)->String{
    report.replace("  \"outbound\":", &format!("  \"recoverable_exceptions\": true,\n  \"typed_error_abi\": \"x0 payload and x1 exact nominal tag\",\n  \"exception_resource_unwinding\": false,\n  \"exception_local_heap_cleanup\": true,\n{}  \"outbound\":",if finally {"  \"finally_pending_completion\": true,\n"}else{""}))
      .replace("console-owned-heap-v1",if finally {"console-owned-heap-finally-v1"}else{"console-owned-heap-exceptions-v1"})
      .replace("no post-startup mapping calls, general allocator, other owners, references, arena, GC, exceptions, proof, listener or database","no post-startup mapping calls, general allocator, other owners, references, arena, GC, proof, listener or database; exact local heap cleanup on recoverable transfer, no guaranteed cleanup on fatal trap or divergence")
}
pub(crate) fn exceptional_heap_verification(report:String,finally:bool)->String{
    let checks=if finally {r#", "exact pending finalizer completion kind checks""#}else{""};
    report.replace("deterministic normal scope cleanup\"]",&format!(r#"deterministic normal scope cleanup", "exact lexical heap cleanup on recoverable transfer", "exact declared nominal error tag checks", "restoration of transient expression stack on recoverable transfer"{checks}]"#))
      .replace("recoverable exceptions","general resource unwinding and guaranteed cleanup on fatal trap or divergence")
}
pub(crate) fn finite_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,stdout:bool,proof_sha:&str)->String {
    security_report(sha,mode,approved_json,raw_hash_json,canonical_hash_json,embedded,stdout,false,false,false)
      .replace("console-bootstrap","console-finite-verification-v1")
      .replace("  \"startup_failure_exit\":",&format!("  \"finite_proof_evidence_sha256\": \"{proof_sha}\",\n  \"precondition_failure_exit\": 78,\n  \"startup_failure_exit\":"))
      .replace("Experimental immutable-value console subset only; no listener, database, escaping or local references, arena, heap, exception or contract backend","Experimental copy-only console with bounded exhaustive finite typed IR proofs and mandatory native precondition gates; no ownership, references, arena, heap, exceptions, networking, database, affine/SMT or generated machine-code correctness proof")
}
pub(crate) fn finite_provenance(sha:&str,source_hash:&str,mode:&str,raw_hash_json:&str,canonical_hash_json:&str,proof_sha:&str)->String{
    provenance(sha,source_hash,mode,raw_hash_json,canonical_hash_json)
      .replace("  \"compiler_version\":",&format!("  \"finite_proof_evidence_sha256\": \"{proof_sha}\",\n  \"compiler_version\":"))
}
pub(crate) fn asset_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,port:u16,name:&str,asset_sha:&str,len:usize,response_len:usize)->String{
    // Inherit this exact closed HTTP authority list. Only evidence and
    // send-attempt budget differ for the immutable compile-time asset.
    http_security(sha,mode,approved_json,raw_hash_json,canonical_hash_json,embedded,port,len,response_len)
        .replace("\"profile\": \"loopback-http-literal-v1\"","\"profile\": \"loopback-http-asset-v1\"")
        .replace("\"http_send_attempts_max\": 16","\"http_send_attempts_max\": 32")
        .replace("16 half-second readiness attempts each read/send phase","16 read and 32 send half-second readiness attempts")
        .replace("Trusted one-shot loopback GET / HTTP/1.1 literal response only; no TLS, general network or application code","Trusted one-shot loopback GET / HTTP/1.1 compile-time HTML snapshot only; stable trusted build tree required; no runtime filesystem, directory routing, HTML sanitization, TLS, general network or application code")
        .replace("  \"payload_bytes\":", &format!("  \"embedded_asset\": {{\"name\": \"{name}\", \"sha256\": \"{asset_sha}\", \"bytes\": {len}, \"mime\": \"text/html; charset=utf-8\"}},\n  \"payload_bytes\":"))
}
pub(crate) fn asset_verification(sha:&str)->String{
    http_verification(sha)
      .replace("exact approved port and literal HTTP root entry","exact approved port and single literal HTML basename")
      .replace("exact immutable sockaddr, root response and strict grammar table bytes","exact immutable sockaddr, HTML snapshot response, loaded manifest and asset digest records, strict grammar table bytes")
      .replace("16 send attempts and complete bounded response advancement","32 send attempts, at most 2048 bytes per send, complete bounded response advancement")
}
pub(crate) fn asset_sbom(sha:&str,name:&str,asset_sha:&str,len:usize)->String{
    format!(r#"{{
  "format": "xeo-bootstrap-inventory-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "components": [{{"name":"Xeo generated AArch64 static one-shot embedded HTML runtime","version":"{}"}},{{"name":"{name}","sha256":"{asset_sha}","bytes":{len},"mime":"text/html; charset=utf-8"}}],
  "dynamically_linked_libraries": [],
  "note": "minimal native component inventory, not a full SPDX/CycloneDX package SBOM"
}}
"#,env!("CARGO_PKG_VERSION"))
}
pub(crate) fn asset_provenance(sha:&str,source_hash:&str,mode:&str,raw_hash_json:&str,canonical_hash_json:&str,name:&str,asset_sha:&str,len:usize)->String{
    provenance(sha,source_hash,mode,raw_hash_json,canonical_hash_json)
        .replace("  \"compiler_version\":",&format!("  \"embedded_asset\": {{\"name\": \"{name}\", \"sha256\": \"{asset_sha}\", \"bytes\": {len}, \"mime\": \"text/html; charset=utf-8\"}},\n  \"compiler_version\":"))
}
pub(crate) fn many_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,port:u16,name:&str,asset_sha:&str,len:usize,response_len:usize,budget:u8)->String{
    asset_security(sha,mode,approved_json,raw_hash_json,canonical_hash_json,embedded,port,name,asset_sha,len,response_len)
        .replace("\"profile\": \"loopback-http-asset-v1\"","\"profile\": \"loopback-http-asset-sequential-v1\"")
        .replace("\"connection_budget\": 1,",&format!("\"connection_budget\": {budget},"))
        .replace("\"listener_state_bytes\": 6680","\"listener_state_bytes\": 6688")
        .replace("  \"http_bad_request_exit\": 76,","  \"http_bad_request_exit\": 76,\n  \"listener_close_failure_exit\": 77,\n  \"client_scratch_bytes_zeroed_before_reaccept\": 6656,\n  \"accepted_client_failure_policy\": \"first nonzero accepted outcome, accept or close failure terminates\",")
        .replace("\"exit\"],","\"close(fd=4)\", \"exit\"],")
        .replace("Trusted one-shot loopback GET / HTTP/1.1 compile-time HTML snapshot only","Trusted bounded sequential loopback GET / HTTP/1.1 compile-time HTML snapshot only")
        .replace("One 5-second accept readiness request","One 5-second accept readiness request per opportunity")
        .replace("Only observed trailing bytes rejected, one response then exit","Only observed trailing bytes rejected; one response or failure per accepted connection, close fd4 and clear scratch before reuse; no keepalive or concurrency")
}
pub(crate) fn many_verification(sha:&str,budget:u8)->String{
    asset_verification(sha)
        .replace("exact approved port and single literal HTML basename","exact approved port, single literal HTML basename and exact literal sequential budget 1..16")
        .replace("complete bounded response advancement\"]",&format!("complete bounded response advancement\", \"exact close fd4 after each accepted outcome\", \"first client failure retained and checked accepted budget {budget}\", \"clear 6656 byte client scratch and reset poll/cursors before reaccept\"]"))
}
pub(crate) fn many_sbom(sha:&str,name:&str,asset_sha:&str,len:usize)->String{
    asset_sbom(sha,name,asset_sha,len).replace("one-shot embedded HTML runtime","bounded sequential embedded HTML runtime")
}
pub(crate) fn many_provenance(sha:&str,source_hash:&str,mode:&str,raw_hash_json:&str,canonical_hash_json:&str,name:&str,asset_sha:&str,len:usize,budget:u8)->String{
    asset_provenance(sha,source_hash,mode,raw_hash_json,canonical_hash_json,name,asset_sha,len)
      .replace("  \"compiler_version\":",&format!("  \"connection_budget\": {budget},\n  \"compiler_version\":"))
}
pub(crate) fn site_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,port:u16,rows:&[String],site_sha:&str,budget:u8)->String {
    many_security(sha,mode,approved_json,raw_hash_json,canonical_hash_json,embedded,port,"unused","unused",0,0,budget)
      .lines().filter(|line|!line.contains("\"embedded_asset\"")&&!line.contains("\"payload_bytes\"")&&!line.contains("\"http_response_bytes\"")).collect::<Vec<_>>().join("\n")
      .replace("loopback-http-asset-sequential-v1","loopback-http-site-sequential-v1")
      .replace("\"listener_state_bytes\": 6688","\"listener_state_bytes\": 6704")
      .replace("\"client_scratch_bytes_zeroed_before_reaccept\": 6656","\"client_scratch_bytes_zeroed_before_reaccept\": 6672")
      .replace("GET / HTTP/1.1 compile-time HTML snapshot only","three exact GET HTTP/1.1 routes for compile-time HTML/CSS/JS snapshots only")
      .replace("  \"connection_budget\":",&format!("  \"embedded_site_manifest_sha256\": \"{site_sha}\",\n  \"embedded_assets\": [{}],\n  \"connection_budget\":",rows.join(", ")))+"\n"
}
pub(crate) fn site_verification(sha:&str,budget:u8)->String {
    many_verification(sha,budget)
      .replace("single literal HTML basename","three literal HTML/CSS/JS basenames")
      .replace("HTML snapshot response, loaded manifest and asset digest records","three exact immutable route and response rows, loaded policy, all asset digests and site manifest")
      .replace("GET / HTTP/1.1","three exact GET HTTP/1.1 routes")
      .replace("6656 byte client scratch","6672 byte client scratch and selected response")
}
pub(crate) fn site_sbom(sha:&str,rows:&[String])->String {
    format!(r#"{{"format":"xeo-bootstrap-inventory-v1","target":"linux-aarch64","executable_sha256":"{sha}","components":[{{"name":"Xeo generated AArch64 bounded static site runtime","version":"{}"}},{}],"dynamically_linked_libraries":[],"note":"minimal native component inventory, not a full SPDX/CycloneDX package SBOM"}}"#,env!("CARGO_PKG_VERSION"),rows.join(", "))+"\n"
}
pub(crate) fn site_provenance(sha:&str,source_hash:&str,mode:&str,raw_hash_json:&str,canonical_hash_json:&str,rows:&[String],site_sha:&str,budget:u8)->String {
    provenance(sha,source_hash,mode,raw_hash_json,canonical_hash_json)
      .replace("  \"compiler_version\":",&format!("  \"embedded_site_manifest_sha256\": \"{site_sha}\",\n  \"embedded_assets\": [{}],\n  \"connection_budget\": {budget},\n  \"compiler_version\":",rows.join(", ")))
}
pub(crate) fn http_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,port:u16,len:usize,response_len:usize)->String {
    format!(r#"{{
  "profile": "loopback-http-literal-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "manifest_mode": "{mode}",
  "manifest_stdout_approved": {approved_json},
  "manifest_source_sha256": {raw_hash_json},
  "effective_manifest_sha256": {canonical_hash_json},
  "manifest_fingerprint_embedded": {embedded},
  "stdout_authorized": false,
  "policy": "deny_by_default",
  "manifest_inbound_tcp_approved": [{port}],
  "inbound_tcp_ports": [{port}],
  "inbound_bind_address": "127.0.0.1",
  "connection_budget": 1,
  "payload_bytes": {len},
  "http_response_bytes": {response_len},
  "http_request_bytes_max": 4096,
  "http_recv_chunk_bytes": 512,
  "http_send_chunk_bytes": 2048,
  "http_read_attempts_max": 16,
  "http_send_attempts_max": 16,
  "listener_state_bytes": 6680,
  "listener_state_executable": false,
  "listener_startup_personality_query": true,
  "outbound": [],
  "filesystem_read": [],
  "filesystem_write": [],
  "environment_access": [],
  "subprocesses": false,
  "post_startup_syscalls": ["ppoll(fixed state,1,null mask)", "accept4(fd=3,null address,nonblock/cloexec)", "recvfrom(fd=4,fixed chunk,512,flags=0,null address)", "sendto(fd=4,fixed scratch,1..2048,null destination,MSG_NOSIGNAL)", "exit"],
  "enforcement": "Linux no_new_privs and seccomp-BPF, AUDIT_ARCH_AARCH64, full-width exact syscall argument comparisons and bounded send length",
  "startup_failure_exit": 125,
  "listener_wait_failure_exit": 75,
  "listener_send_failure_exit": 74,
  "http_bad_request_exit": 76,
  "policy_embedded_in_executable": true,
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance",
  "limitations": ["Trusted one-shot loopback GET / HTTP/1.1 literal response only; no TLS, general network or application code", "One 5-second accept readiness request and at most 16 half-second readiness attempts each read/send phase; no hard wall-clock schedule guarantee", "Only observed trailing bytes rejected, one response then exit", "No separate runtime self-verification of sidecar integrity"]
}}
"#)
}
pub(crate) fn http_verification(sha:&str)->String{
    format!(r#"{{
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "static_checks_performed": ["exact approved port and literal HTTP root entry", "exact immutable sockaddr, root response and strict grammar table bytes", "bounded RW nonexec listener state and exact readonly seccomp filter", "static ELF architecture and segment validation"],
  "runtime_checks": ["no_new_privs", "startup personality query rejects READ_IMPLIES_EXEC and failure", "stdio descriptor existence and close_range", "exact listener fd3, loopback bind and listen", "seccomp startup success", "bounded ppoll readiness and exact fd4", "4096 byte request ceiling, 512 byte reads, 16 read attempts", "exact GET / HTTP/1.1 and approved Host, unique header allowlist, observed trailing rejection", "16 send attempts and complete bounded response advancement"],
  "formal_verification": "unsupported in AArch64 subset",
  "proven_properties": [],
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance"
}}
"#)
}
pub(crate) fn http_sbom(sha:&str)->String{
    format!(r#"{{
  "format": "xeo-bootstrap-inventory-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "components": [{{"name":"Xeo generated AArch64 static one-shot literal HTTP runtime","version":"{}"}}],
  "dynamically_linked_libraries": [],
  "note": "minimal native component inventory, not a full SPDX/CycloneDX package SBOM"
}}
"#,env!("CARGO_PKG_VERSION"))
}
pub(crate) fn listener_security(sha:&str,mode:&str,approved_json:&str,raw_hash_json:&str,canonical_hash_json:&str,embedded:bool,port:u16,len:usize)->String {
    format!(r#"{{
  "profile": "loopback-listener-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "manifest_mode": "{mode}",
  "manifest_stdout_approved": {approved_json},
  "manifest_source_sha256": {raw_hash_json},
  "effective_manifest_sha256": {canonical_hash_json},
  "manifest_fingerprint_embedded": {embedded},
  "stdout_authorized": false,
  "policy": "deny_by_default",
  "manifest_inbound_tcp_approved": [{port}],
  "inbound_tcp_ports": [{port}],
  "inbound_bind_address": "127.0.0.1",
  "connection_budget": 1,
  "payload_bytes": {len},
  "listener_state_bytes": 24,
  "listener_state_executable": false,
  "listener_startup_personality_query": true,
  "outbound": [],
  "filesystem_read": [],
  "filesystem_write": [],
  "environment_access": [],
  "subprocesses": false,
  "post_startup_syscalls": ["ppoll(fixed state,1,5s,null mask)", "accept4(fd=3,null address,nonblock/cloexec)", "sendto(fd=4,exact readonly payload,null destination)", "exit"],
  "enforcement": "Linux no_new_privs and seccomp-BPF, AUDIT_ARCH_AARCH64, full-width exact syscall argument comparisons",
  "startup_failure_exit": 125,
  "listener_wait_failure_exit": 75,
  "listener_send_failure_exit": 74,
  "policy_embedded_in_executable": true,
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance",
  "limitations": ["Trusted one-shot loopback only, no general network or application code", "One 5-second readiness request, no hard wall-clock schedule guarantee", "One nonblocking literal send, partial send fails", "No separate runtime self-verification of sidecar integrity"]
}}
"#)
}
pub(crate) fn listener_verification(sha:&str)->String{
    format!(r#"{{
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "static_checks_performed": ["exact approved port and raw literal entry", "exact immutable sockaddr and payload bytes", "bounded RW nonexec listener state and exact readonly seccomp filter", "static ELF architecture and segment validation"],
  "runtime_checks": ["no_new_privs", "startup personality query rejects READ_IMPLIES_EXEC and failure", "stdio descriptor existence and close_range", "exact listener fd3, loopback bind and listen", "seccomp startup success", "one bounded ppoll readiness", "exact accepted fd4", "complete single nonblocking literal send"],
  "formal_verification": "unsupported in AArch64 subset",
  "proven_properties": [],
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance"
}}
"#)
}
pub(crate) fn listener_sbom(sha:&str)->String{
    format!(r#"{{
  "format": "xeo-bootstrap-inventory-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "components": [{{"name":"Xeo generated AArch64 static raw listener runtime","version":"{}"}}],
  "dynamically_linked_libraries": [],
  "note": "minimal native component inventory, not a full SPDX/CycloneDX package SBOM"
}}
"#,env!("CARGO_PKG_VERSION"))
}
pub(crate) fn security_report(
    sha: &str,
    mode: &str,
    approved_json: &str,
    raw_hash_json: &str,
    canonical_hash_json: &str,
    embedded: bool,
    stdout: bool,
    arena: bool,
    exceptions: bool,
    finally: bool,
) -> String {
    let profile = if arena && finally {
        "console-arena-finally-v1"
    } else if arena && exceptions {
        "console-arena-exceptions-v1"
    } else if finally {
        "console-finally-v1"
    } else if exceptions {
        "console-exceptions-v1"
    } else if arena {
        "console-arena-v1"
    } else {
        "console-bootstrap"
    };
    let arena_fields = if arena {
        format!(
            "  \"arena_cells\": {},\n  \"arena_bss_bytes\": {},\n  \"arena_bss_zero_initialized\": true,\n  \"arena_bss_executable\": false,\n  \"arena_startup_personality_query\": true,\n  \"arena_invalid_handle_exit\": 71,\n  \"arena_exhausted_exit\": 72,\n",
            xeo_compiler::aarch64::ARENA_CELLS,
            xeo_compiler::aarch64::ARENA_BYTES
        )
    } else {
        String::new()
    };
    let exception_fields = if arena && exceptions {
        "  \"recoverable_exceptions\": true,\n  \"typed_error_abi\": \"x0 payload and x1 exact nominal tag\",\n  \"exception_resource_unwinding\": false,\n  \"exception_local_arena_cleanup\": true,\n".to_owned()
    } else if exceptions {
        "  \"recoverable_exceptions\": true,\n  \"typed_error_abi\": \"x0 payload and x1 exact nominal tag\",\n  \"exception_resource_unwinding\": false,\n".to_owned()
    } else {
        String::new()
    };
    let finally_fields = if finally { "  \"finally_pending_completion\": true,\n" } else { "" };
    let limitations = if arena && finally {
        "Experimental local bounded scalar arena, typed exceptions and finally; deterministic lexical arena cleanup on ordinary and recoverable transfers only; no affine signatures, references, heap, general resource unwinding or fatal cleanup; no network, database or contract backend"
    } else if arena && exceptions {
        "Experimental local bounded scalar arena and typed exceptions; deterministic lexical arena cleanup on ordinary and recoverable transfers only; no affine signatures, references, heap, general resource unwinding or fatal cleanup; no network, database or contract backend"
    } else if finally {
        "Experimental copy-only typed exceptions and finally; no ownership, reference, arena, heap or resource unwinding; fatal traps and divergence do not promise cleanup; no network, database or contract backend"
    } else if exceptions {
        "Experimental copy-only typed exceptions console subset; no finally, ownership, reference, arena, heap or resource unwinding; no network, database or contract backend"
    } else if arena {
        "Experimental bounded 128-cell scalar arena console subset only; no listener, database, escaping or local references, heap, exception or contract backend"
    } else {
        "Experimental immutable-value console subset only; no listener, database, escaping or local references, arena, heap, exception or contract backend"
    };
    let syscalls = if stdout {
        r#"["write(fd=1)", "exit"]"#
    } else {
        r#"["exit"]"#
    };
    format!(
        r#"{{
  "profile": "{profile}",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "manifest_mode": "{mode}",
  "manifest_stdout_approved": {approved_json},
  "manifest_source_sha256": {raw_hash_json},
  "effective_manifest_sha256": {canonical_hash_json},
  "manifest_fingerprint_embedded": {embedded},
  "stdout_authorized": {stdout},
  "policy": "deny_by_default",
  "manifest_inbound_tcp_approved": null,
  "inbound_tcp_ports": [],
  "inbound_bind_address": null,
{arena_fields}{exception_fields}{finally_fields}  "outbound": [],
  "filesystem_read": [],
  "filesystem_write": [],
  "environment_access": [],
  "subprocesses": false,
  "post_startup_syscalls": {syscalls},
  "enforcement": "Linux no_new_privs and seccomp-BPF, AUDIT_ARCH_AARCH64 check, exact syscall and full 64-bit stdout descriptor allowlist",
  "startup_failure_exit": 125,
  "policy_embedded_in_executable": true,
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance",
  "limitations": ["{limitations}", "Console stdout may be any inherited fd 1 authorized by the launcher", "No general resource limits or wall-clock scheduling guarantee", "No separate runtime self-verification of sidecar integrity"]
}}
"#
    )
}

pub(crate) fn verification_report(sha: &str, arena: bool, exceptions: bool, finally: bool) -> String {
    let checks = if arena && finally {
        r#", "exact declared nominal error tag checks", "restoration of transient expression stack on recoverable transfer", "exact pending finalizer completion kind checks", "unsigned arena handle range and occupancy", "arena capacity and deterministic normal cleanup", "bounded page-separated zero-file-byte non-executable arena BSS", "startup personality query rejects READ_IMPLIES_EXEC and failure", "exact lexical arena cleanup on recoverable transfer""#
    } else if arena && exceptions {
        r#", "exact declared nominal error tag checks", "restoration of transient expression stack on recoverable transfer", "unsigned arena handle range and occupancy", "arena capacity and deterministic normal cleanup", "bounded page-separated zero-file-byte non-executable arena BSS", "startup personality query rejects READ_IMPLIES_EXEC and failure", "exact lexical arena cleanup on recoverable transfer""#
    } else if finally {
        r#", "exact declared nominal error tag checks", "restoration of transient expression stack on recoverable transfer", "exact pending finalizer completion kind checks""#
    } else if exceptions {
        r#", "exact declared nominal error tag checks", "restoration of transient expression stack on recoverable transfer""#
    } else if arena {
        r#", "unsigned arena handle range and occupancy", "arena capacity and deterministic normal cleanup", "bounded page-separated zero-file-byte non-executable arena BSS", "startup personality query rejects READ_IMPLIES_EXEC and failure""#
    } else {
        ""
    };
    let unsupported = if arena && exceptions {
        "affine signatures, owned scalar wrappers, heap and reference interaction"
    } else if exceptions {
        "owner, arena, heap and reference interaction"
    } else if arena {
        "heap owners"
    } else {
        "arena and heap owners"
    };
    let exception_limit = if arena && exceptions {
        "general resource unwinding and guaranteed cleanup on fatal trap or divergence"
    } else if finally {
        "resource unwinding and guaranteed finalization on fatal trap or divergence"
    } else if exceptions {
        "finally and resource unwinding"
    } else {
        "recoverable exceptions"
    };
    format!(
        r#"{{
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "static_checks_performed": ["lexer", "parser", "name_resolution", "concrete_type_checking", "integer_literal_range_check", "mutable_binding_check", "conservative_return_analysis", "console_import_check", "capability_manifest_check", "closed_AArch64_typed_IR_whitelist", "whole_value_frame_and_argument_slot_type_checks", "static_ELF_architecture_and_segment_validation"],
  "runtime_checks": ["fixed-width signed and unsigned checked arithmetic", "division by zero", "checked numeric conversions", "seccomp startup success"{checks}],
  "formal_verification": "unsupported in AArch64 subset",
  "proven_properties": [],
  "unsupported": ["full language native parity", "native contract proof or precondition evidence", "unsupported array forms and local/escaping references", "{unsupported}", "{exception_limit}", "network and database profiles"],
  "native_kernel_validation": "requires separate real Linux AArch64 acceptance"
}}
"#
    )
}
pub(crate) fn sbom(sha: &str, arena: bool, exceptions: bool, finally: bool) -> String {
    let runtime = if arena && finally {
        "Xeo generated AArch64 machine code, console, fixed scalar arena, typed exception and finally runtime"
    } else if arena && exceptions {
        "Xeo generated AArch64 machine code, console, fixed scalar arena and typed exception runtime"
    } else if finally {
        "Xeo generated AArch64 machine code, console, typed exception and finally runtime"
    } else if exceptions {
        "Xeo generated AArch64 machine code, console and typed exception runtime"
    } else if arena {
        "Xeo generated AArch64 machine code, console and fixed scalar arena runtime"
    } else {
        "Xeo generated AArch64 machine code and console runtime"
    };
    format!(
        r#"{{
  "format": "xeo-bootstrap-inventory-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "components": [{{"name":"{runtime}","version":"{}"}}],
  "dynamically_linked_libraries": [],
  "note": "minimal native component inventory, not a full SPDX/CycloneDX package SBOM"
}}
"#,
        env!("CARGO_PKG_VERSION")
    )
}
pub(crate) fn provenance(
    sha: &str,
    source_hash: &str,
    mode: &str,
    raw_hash_json: &str,
    canonical_hash_json: &str,
) -> String {
    format!(
        r#"{{
  "format": "xeo-bootstrap-provenance-v1",
  "target": "linux-aarch64",
  "executable_sha256": "{sha}",
  "source_sha256": "{source_hash}",
  "manifest_mode": "{mode}",
  "manifest_source_sha256": {raw_hash_json},
  "effective_manifest_sha256": {canonical_hash_json},
  "compiler_version":"{}",
  "backend":"typed IR to AArch64 assembly, GNU AArch64 as and ld",
  "signed_attestation": false
}}
"#,
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn sample() -> Vec<u8> {
        let mut b = vec![0u8; 256];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        put16(&mut b, 16, 2);
        put16(&mut b, 18, 183);
        put32(&mut b, 20, 1);
        put64(&mut b, 24, 0x4000b0);
        put64(&mut b, 32, 64);
        put16(&mut b, 52, 64);
        put16(&mut b, 54, 56);
        put16(&mut b, 56, 2);
        put32(&mut b, 64, 1);
        put32(&mut b, 68, 5);
        put64(&mut b, 80, 0x400000);
        put64(&mut b, 96, 256);
        put64(&mut b, 104, 256);
        put32(&mut b, 120, 0x6474e551);
        put32(&mut b, 124, 6);
        b
    }
    #[test]
    fn rejects_wrong_machine_dynamic_wx_unbacked_entry_and_stack() {
        let b = sample();
        assert!(validate_elf_bytes(&b, false).is_ok());
        for (off, value, width) in [
            (18, 62, 2),
            (64, 3, 4),
            (64, 2, 4),
            (68, 7, 4),
            (68, 6, 4),
            (124, 7, 4),
            (120, 0, 4),
            (32, u64::MAX, 8),
            (24, 0x4000b1, 8),
            (24, 0x400100, 8),
            (96, 512, 8),
        ] {
            let mut mutated = b.clone();
            match width {
                2 => put16(&mut mutated, off, value as u16),
                4 => put32(&mut mutated, off, value as u32),
                _ => put64(&mut mutated, off, value),
            }
            assert!(
                validate_elf_bytes(&mutated, false).is_err(),
                "accepted mutated offset {off}"
            );
        }
    }
    #[test]
    fn typed_gc_metadata_binds_exact_immutable_table_addresses_and_bytes(){
        use xeo_compiler::{ir::GcLayout,types::Primitive};
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,160,520);put64(&mut b,168,65536);put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);put64(&mut b,sh+32,520);put64(&mut b,sh+48,65536);
        let va=u64::from_le_bytes(b[80..88].try_into().unwrap())+256;
        let mut roots=[0u8;64];roots[0]=1;
        let layout=GcLayout{types:vec![("Bool".into(),Primitive::Bool)],roots};
        b[256..272].copy_from_slice(&xeo_compiler::aarch64_gc::TYPED_METADATA_MAGIC);
        for (i,v) in [0x420000,0x420008,1,64,va+72,va+136,1].into_iter().enumerate(){put64(&mut b,272+i*8,v);}
        b[328..392].copy_from_slice(&roots);b[392..394].copy_from_slice(&[0,1]);
        assert_eq!(validate_elf_region(&b,Some(520)),Ok(Some(0x420000)));
        assert!(validate_typed_gc_evidence(&b,0x420000,1,&layout).is_ok());
        for offset in [256,272,280,288,296,304,312,320,328,391,392,393]{let mut q=b.clone();q[offset]^=1;assert!(validate_typed_gc_evidence(&q,0x420000,1,&layout).is_err(),"offset {offset}");}
        let mut q=b.clone();q[400..416].copy_from_slice(&xeo_compiler::aarch64_gc::TYPED_METADATA_MAGIC);
        assert!(validate_typed_gc_evidence(&q,0x420000,1,&layout).is_err());
    }
    #[test]
    fn bounded_gc_exact_loaded_base_root_and_budget_metadata(){
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,160,520);put64(&mut b,168,65536);put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);put64(&mut b,sh+32,520);put64(&mut b,sh+48,65536);
        b[256..272].copy_from_slice(&xeo_compiler::aarch64_gc::METADATA_MAGIC);
        put64(&mut b,272,0x420000);put64(&mut b,280,0x420008);put64(&mut b,288,16);put64(&mut b,296,1024);
        assert_eq!(validate_elf_region(&b,Some(520)),Ok(Some(0x420000)));
        assert!(validate_gc_evidence(&b,0x420000,16).is_ok());
        assert!(validate_gc_evidence(&b,0x420008,16).is_err());
        assert!(validate_gc_evidence(&b,0x420000,1).is_err());
        for offset in [256,272,280,288,296]{let mut q=b.clone();q[offset]^=1;assert!(validate_gc_evidence(&q,0x420000,16).is_err());}
        let mut q=b.clone();q[320..336].copy_from_slice(&xeo_compiler::aarch64_gc::METADATA_MAGIC);
        assert!(validate_gc_evidence(&q,0x420000,16).is_err());
        let mut q=b.clone();put64(&mut q,160,528);assert!(validate_elf_region(&q,Some(520)).is_err());
    }
    #[test]
    fn bounded_heap_base_and_budget_exact_loaded_metadata(){
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,160,8);put64(&mut b,168,65536);put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);put64(&mut b,sh+32,8);put64(&mut b,sh+48,65536);
        b[256..272].copy_from_slice(&xeo_compiler::aarch64::HEAP_METADATA_MAGIC);
        put64(&mut b,272,0x420000);put64(&mut b,280,16);
        assert_eq!(validate_elf_region(&b,Some(8)),Ok(Some(0x420000)));
        assert!(validate_heap_evidence(&b,0x420000,16).is_ok());
        assert!(validate_heap_evidence(&b,0x420008,16).is_err());
        assert!(validate_heap_evidence(&b,0x420000,1).is_err());
        assert!(validate_elf_region(&b,Some(1152)).is_err());
        let mut q=b.clone();q[300..316].copy_from_slice(&xeo_compiler::aarch64::HEAP_METADATA_MAGIC);
        assert!(validate_heap_evidence(&q,0x420000,16).is_err());
        let mut q=b.clone();q[256]^=1;
        assert!(validate_heap_evidence(&q,0x420000,16).is_err());
        let mut q=b.clone();put64(&mut q,160,16);
        assert!(validate_elf_region(&q,Some(8)).is_err());
    }

    #[test]
    fn finite_evidence_requires_unique_loaded_immutable_bytes(){
        let mut b=sample();b.resize(512,0);
        let marker=b"XEO_FINITE_PROOF_V2\0source-bound-model\0digest\0";
        b[192..192+marker.len()].copy_from_slice(marker);
        put64(&mut b,96,256);put64(&mut b,104,256);
        assert!(validate_elf_bytes(&b,false).is_ok());
        assert!(validate_finite_readonly_evidence(&b,marker).is_ok());
        let mut q=b.clone();q[200]^=1;
        assert!(validate_finite_readonly_evidence(&q,marker).is_err());
        let mut q=b.clone();q[300..300+marker.len()].copy_from_slice(marker);q[192..192+marker.len()].fill(0);
        assert!(validate_finite_readonly_evidence(&q,marker).is_err());
        let mut q=b.clone();put64(&mut q,96,512);put64(&mut q,104,512);q[300..300+marker.len()].copy_from_slice(marker);
        assert!(validate_finite_readonly_evidence(&q,marker).is_err());
    }

    #[test]
    fn site_exact_route_table_and_all_loaded_records(){
        use xeo_compiler::{aarch64_http as http,aarch64_listener as net};
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,160,6704);put64(&mut b,168,65536);put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);
        put64(&mut b,sh+32,6704);put64(&mut b,sh+48,65536);
        let m=xeo_compiler::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18084]\n").unwrap();
        let p=xeo_compiler::check_aarch64_with_asset_loader("import std.web fn main(){web.serveSite(18084,3,\"a.html\",\"b.css\",\"c.js\")}",Some(&m),|n|Ok(n.to_owned())).unwrap();
        let l=p.listener.as_ref().unwrap();let grammar=http::grammar(l.port);
        b[256..272].copy_from_slice(&net::sockaddr(l.port));
        for (i,(line,response)) in http::site_rows(l).iter().enumerate(){
            let row=272+32*i;let line_off=2000+256*i;let response_off=line_off+64;
            put64(&mut b,row,0x400000+line_off as u64);put64(&mut b,row+8,line.len() as u64);
            put64(&mut b,row+16,0x400000+response_off as u64);put64(&mut b,row+24,response.len() as u64);
            b[line_off..line_off+line.len()].copy_from_slice(line.as_bytes());
            b[response_off..response_off+response.len()].copy_from_slice(response.as_bytes());
        }
        b[512..512+grammar.len()].copy_from_slice(&grammar);
        b[704..720].copy_from_slice(&http::SITE_METADATA_MAGIC);put64(&mut b,720,0x400100);put64(&mut b,728,0x400110);put64(&mut b,736,0x400200);put64(&mut b,744,3);
        let filter=http::expected_filter_bytes_for(0x420000,true).unwrap();let desc=752+filter.len();
        b[752..desc].copy_from_slice(&filter);put16(&mut b,desc,(filter.len()/8) as u16);put64(&mut b,desc+8,0x4002f0);
        assert_eq!(validate_elf_region(&b,Some(6704)),Ok(Some(0x420000)));
        assert!(validate_elf_region(&b,Some(6688)).is_err());
        assert!(validate_listener_evidence(&b,l,0x420000).is_ok());
        for offset in [272,280,288,296,304,312,320,328,336,344,352,360,704,720,728,736,744,752,desc,2000,2064,2256,2320,2512,2576]{
            let mut x=b.clone();x[offset]^=1;
            assert!(validate_listener_evidence(&x,l,0x420000).is_err(),"accepted changed offset {offset}");
        }
        let policy=b"policy-record";let records=[b"asset-a".as_slice(),b"asset-b".as_slice(),b"asset-c".as_slice(),b"site-manifest".as_slice()];
        b[3000..3000+policy.len()].copy_from_slice(policy);
        for (i,record) in records.iter().enumerate(){let off=3100+64*i;b[off..off+record.len()].copy_from_slice(record);}
        for (i,record) in records.iter().enumerate(){
            assert!(validate_asset_readonly_evidence(&b,Some(policy),Some(record)).is_ok());
            let mut x=b.clone();x[3100+64*i]^=1;
            assert!(validate_asset_readonly_evidence(&x,Some(policy),Some(record)).is_err());
        }
    }

    #[test]
    fn sequential_asset_metadata_budget_and_exact_region_filter(){
        use xeo_compiler::{aarch64_http as http,aarch64_listener as net};
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,160,6688);put64(&mut b,168,65536);put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);
        put64(&mut b,sh+32,6688);put64(&mut b,sh+48,65536);
        let l=xeo_compiler::ir::Listener{port:18083,payload:"root".into(),http:true,asset_name:Some("index.html".into()),connection_budget:Some(3),site_assets:vec![]};
        let response=http::response(&l);let grammar=http::grammar(l.port);
        b[256..272].copy_from_slice(&net::sockaddr(l.port));b[272..272+response.len()].copy_from_slice(response.as_bytes());b[512..512+grammar.len()].copy_from_slice(&grammar);
        b[704..720].copy_from_slice(&http::MANY_METADATA_MAGIC);put64(&mut b,720,0x400100);put64(&mut b,728,0x400110);put64(&mut b,736,0x400200);put64(&mut b,744,3);
        let filter=http::expected_filter_bytes_for(0x420000,true).unwrap();let desc=752+filter.len();
        b[752..desc].copy_from_slice(&filter);put16(&mut b,desc,(filter.len()/8) as u16);put64(&mut b,desc+8,0x4002f0);
        assert_eq!(validate_elf_region(&b,Some(6688)),Ok(Some(0x420000)));
        assert!(validate_listener_evidence(&b,&l,0x420000).is_ok());
        assert!(validate_elf_region(&b,Some(6680)).is_err());
        let mut broken=b.clone();put64(&mut broken,744,4);
        assert!(validate_listener_evidence(&broken,&l,0x420000).is_err());
        let mut old=l.clone();old.connection_budget=None;
        assert!(validate_listener_evidence(&b,&old,0x420000).is_err());
        for off in [704,720,728,736,752,desc,desc+8]{
            let mut broken=b.clone();broken[off]^=1;
            assert!(validate_listener_evidence(&broken,&l,0x420000).is_err());
        }
    }

    #[test]
    fn html_asset_exact_loaded_immutable_evidence_and_response(){
        use xeo_compiler::{aarch64_http as http,aarch64_listener as net};
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,160,6680);put64(&mut b,168,65536);put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);
        put64(&mut b,sh+32,6680);put64(&mut b,sh+48,65536);
        let l=xeo_compiler::ir::Listener{port:18082,payload:"é\0".into(),http:true,asset_name:Some("index.html".into()),connection_budget:None,site_assets:vec![]};
        let response=http::response(&l);let grammar=http::grammar(l.port);
        b[256..272].copy_from_slice(&net::sockaddr(l.port));b[272..272+response.len()].copy_from_slice(response.as_bytes());b[512..512+grammar.len()].copy_from_slice(&grammar);
        b[704..720].copy_from_slice(&http::METADATA_MAGIC);put64(&mut b,720,0x400100);put64(&mut b,728,0x400110);put64(&mut b,736,0x400200);
        let filter=http::expected_filter_bytes(0x420000).unwrap();let desc=744+filter.len();
        b[744..desc].copy_from_slice(&filter);put16(&mut b,desc,(filter.len()/8) as u16);put64(&mut b,desc+8,0x4002e8);
        let manifest=b"XEO_CAPABILITY_POLICY_V1\0canonical\0";
        let asset=b"XEO_EMBEDDED_ASSET_V1\0index.html\03\0digest\0";
        b[3000..3000+manifest.len()].copy_from_slice(manifest);b[3100..3100+asset.len()].copy_from_slice(asset);
        assert_eq!(validate_elf_region(&b,Some(6680)),Ok(Some(0x420000)));
        assert!(validate_listener_evidence(&b,&l,0x420000).is_ok());
        assert!(validate_asset_readonly_evidence(&b,Some(manifest),Some(asset)).is_ok());
        assert!(validate_asset_readonly_evidence(&b,None,Some(asset)).is_err());
        for (record,off) in [(manifest.as_slice(),3000),(asset.as_slice(),3100)]{
            let mut broken=b.clone();broken[off]^=1;
            broken.extend_from_slice(record);
            assert!(validate_asset_readonly_evidence(&broken,Some(manifest),Some(asset)).is_err());
        }
        b[272+response.len()-1]^=1;
        assert!(validate_listener_evidence(&b,&l,0x420000).is_err());
    }

    #[test]
    fn literal_http_exact_response_grammar_state_and_filter() {
        use xeo_compiler::{aarch64_http as http,aarch64_listener as net};
        let mut b=sample();b.resize(4352,0);
        put16(&mut b,56,3);put64(&mut b,96,4096);put64(&mut b,104,4096);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);put64(&mut b,136,0x420000);
        put64(&mut b,144,0x420000);put64(&mut b,160,6680);put64(&mut b,168,65536);
        put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,4096);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=4160;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);
        put64(&mut b,sh+32,6680);put64(&mut b,sh+48,65536);
        let l=xeo_compiler::ir::Listener{port:18081,payload:"café".into(),http:true,asset_name:None,connection_budget:None,site_assets:vec![]};
        let response=http::response(&l);let grammar=http::grammar(l.port);
        b[256..272].copy_from_slice(&net::sockaddr(l.port));b[272..272+response.len()].copy_from_slice(response.as_bytes());
        b[512..512+grammar.len()].copy_from_slice(&grammar);
        b[704..720].copy_from_slice(&http::METADATA_MAGIC);put64(&mut b,720,0x400100);put64(&mut b,728,0x400110);put64(&mut b,736,0x400200);
        let filter=http::expected_filter_bytes(0x420000).unwrap();let desc=744+filter.len();
        b[744..desc].copy_from_slice(&filter);put16(&mut b,desc,(filter.len()/8) as u16);put64(&mut b,desc+8,0x4002e8);
        assert_eq!(validate_elf_region(&b,Some(6680)),Ok(Some(0x420000)));
        assert!(validate_listener_evidence(&b,&l,0x420000).is_ok());
        assert!(validate_elf_region(&b,Some(24)).is_err());
        assert!(validate_elf_bytes(&b,true).is_err());
        for off in [256,258,260,272,272+response.len()-1,512,512+grammar.len()-1,704,720,728,736,744,desc,desc+8]{
            let mut broken=b.clone();broken[off]^=1;
            assert!(validate_listener_evidence(&broken,&l,0x420000).is_err(),"offset {off}");
        }
        let mut other=l.clone();other.port+=1;assert!(validate_listener_evidence(&b,&other,0x420000).is_err());
    }

    #[test]
    fn raw_listener_exact_state_endpoint_payload_filter_and_descriptor() {
        use xeo_compiler::aarch64_listener as net;
        let mut b=sample();
        b.resize(2304,0);
        put16(&mut b,56,3);
        put64(&mut b,96,2048);put64(&mut b,104,2048);put64(&mut b,112,65536);
        put32(&mut b,120,1);put32(&mut b,124,6);
        put64(&mut b,128,0);put64(&mut b,136,0x420000);put64(&mut b,144,0x420000);
        put64(&mut b,152,0);put64(&mut b,160,24);put64(&mut b,168,65536);
        put32(&mut b,176,0x6474e551);put32(&mut b,180,6);
        put64(&mut b,40,2048);put16(&mut b,58,64);put16(&mut b,60,2);
        let sh=2112;put32(&mut b,sh+4,8);put64(&mut b,sh+8,3);put64(&mut b,sh+16,0x420000);
        put64(&mut b,sh+32,24);put64(&mut b,sh+48,65536);
        let l=xeo_compiler::ir::Listener{port:18080,payload:"literal".into(),http:false,asset_name:None,connection_budget:None,site_assets:vec![]};
        b[256..272].copy_from_slice(&net::sockaddr(l.port));b[272..279].copy_from_slice(l.payload.as_bytes());
        b[288..304].copy_from_slice(&net::METADATA_MAGIC);put64(&mut b,304,0x400100);put64(&mut b,312,0x400110);
        let filter=net::expected_filter_bytes(l.payload.len(),0x420000,0x400110).unwrap();
        let desc=320+filter.len();b[320..desc].copy_from_slice(&filter);put16(&mut b,desc,(filter.len()/8) as u16);put64(&mut b,desc+8,0x400140);
        assert_eq!(validate_elf_region(&b,Some(24)),Ok(Some(0x420000)));
        assert!(validate_listener_evidence(&b,&l,0x420000).is_ok());
        assert!(validate_elf_bytes(&b,false).is_err());assert!(validate_elf_bytes(&b,true).is_err());
        for off in [256,258,260,263,264,272,288,304,312,320,desc,desc+8] {
            let mut broken=b.clone();broken[off]^=1;
            assert!(validate_listener_evidence(&broken,&l,0x420000).is_err(),"offset {off}");
        }
        for off in [124,136,152,160,168,sh+4,sh+8,sh+16,sh+32,sh+48] {
            let mut broken=b.clone();broken[off]^=1;
            assert!(validate_elf_region(&broken,Some(24)).is_err(),"offset {off}");
        }
        let mut duplicate=b.clone();duplicate[1800..1832].copy_from_slice(&b[288..320]);
        assert!(validate_listener_evidence(&duplicate,&l,0x420000).is_err());
        let mut other=l.clone();other.port+=1;
        assert!(validate_listener_evidence(&b,&other,0x420000).is_err());
        other=l.clone();other.payload="changed".into();
        assert!(validate_listener_evidence(&b,&other,0x420000).is_err());
        assert!(validate_listener_evidence(&b,&l,0x430000).is_err());
    }

    #[test]
    fn arena_elf_accepts_only_exact_page_aligned_nobits_region() {
        let mut b = sample();
        b.resize(640, 0);
        put16(&mut b, 56, 3); // RX, arena RW, GNU_STACK
        put64(&mut b, 112, 65536); // RX p_align
        put32(&mut b, 120, 1);
        put32(&mut b, 124, 6);
        put64(&mut b, 128, 0);
        put64(&mut b, 136, 0x420000);
        put64(&mut b, 144, 0x420000);
        put64(&mut b, 152, 0);
        put64(&mut b, 160, 1152);
        put64(&mut b, 168, 65536);
        put32(&mut b, 176, 0x6474e551);
        put32(&mut b, 180, 6);
        put64(&mut b, 40, 384);
        put16(&mut b, 58, 64);
        put16(&mut b, 60, 2);
        let sh = 448;
        put32(&mut b, sh + 4, 8);
        put64(&mut b, sh + 8, 3);
        put64(&mut b, sh + 16, 0x420000);
        put64(&mut b, sh + 32, 1152);
        put64(&mut b, sh + 48, 65536);
        assert!(validate_elf_bytes(&b, true).is_ok());
        assert!(validate_elf_bytes(&b, false).is_err());
        assert!(validate_elf_bytes(&sample(), true).is_err());
        for (off, val, width) in [
            (124, 7, 4),
            (128, 1, 8),
            (136, 0x420008, 8),
            (136, 0x400000, 8),
            (152, 1, 8),
            (160, 1153, 8),
            (160, 1151, 8),
            (168, 4096, 8),
            (sh + 4, 1, 4),
            (sh + 8, 7, 8),
            (sh + 16, 0x430000, 8),
            (sh + 32, 1153, 8),
            (sh + 48, 8, 8),
            (40, u64::MAX, 8),
            (60, 0, 2),
        ] {
            let mut wrong = b.clone();
            match width {
                2 => put16(&mut wrong, off, val as u16),
                4 => put32(&mut wrong, off, val as u32),
                _ => put64(&mut wrong, off, val),
            }
            assert!(
                validate_elf_bytes(&wrong, true).is_err(),
                "accepted arena ELF mutation at {off}"
            );
        }
        let mut extra = b.clone();
        put16(&mut extra, 56, 4);
        extra.copy_within(120..176, 232);
        assert!(validate_elf_bytes(&extra, true).is_err());
    }

    #[test]
    fn linked_filter_bytes_and_descriptor_are_required() {
        for stdout in [false, true] {
            let mut b = sample();
            b.resize(512, 0);
            put64(&mut b, 96, 512);
            put64(&mut b, 104, 512);
            let filter = xeo_compiler::aarch64::expected_filter_bytes(stdout);
            let off = 256;
            b[off..off + filter.len()].copy_from_slice(&filter);
            let fp = off + filter.len();
            put16(&mut b, fp, (filter.len() / 8) as u16);
            put64(&mut b, fp + 8, 0x400000 + off as u64);
            validate_elf_bytes(&b, false).unwrap();
            validate_embedded_policy(&b, stdout).unwrap();
            assert!(validate_embedded_policy(&b, !stdout).is_err());
            let mut broken = b.clone();
            put64(&mut broken, fp + 8, 0x400000 + off as u64 + 8);
            assert!(validate_embedded_policy(&broken, stdout).is_err());
            let mut broken = b.clone();
            broken[off + 4] ^= 1;
            assert!(validate_embedded_policy(&broken, stdout).is_err());
            let mut broken = b.clone();
            broken[fp + 2] = 1;
            assert!(validate_embedded_policy(&broken, stdout).is_err());
        }
    }
}
