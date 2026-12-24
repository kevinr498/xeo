//! Generic bounded native transaction plan v7; fixed slots and unrolled
//! checked action sequence. The child holds no database authority.
use crate::{
    db::{OrderedAction, OrderedApplication, OrderedArgument, OrderedKind, Scalar},
    types::Integer,
};
use std::fmt::Write;
pub const REQUEST_BYTES: usize = 176;
pub const RESPONSE_BYTES: usize = 64;
pub const WORDS: usize = 16;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Status {
    Committed = 0,
    NoDispatch = 1,
    BeginFailed = 2,
    LookupFailed = 3,
    InsertFailed = 4,
    RollbackUnconfirmed = 5,
    CommitUnknown = 6,
    Ack = 7,
    Serialization = 11,
    Missing = 12,
    CatalogRefused = 13,
    TenantMismatch = 14,
    VersionConflictOrMissing = 15,
    RuntimeConservationMismatch = 16,
    RuntimeDebitMismatch = 17,
    RuntimeTransferMismatch = 18,
    Absent = 19,
}
impl Status {
    pub fn exit_code(self) -> Option<i32> {
        Some(match self {
            Self::Committed => 0,
            Self::NoDispatch => 83,
            Self::BeginFailed => 84,
            Self::LookupFailed => 85,
            Self::InsertFailed => 86,
            Self::RollbackUnconfirmed => 87,
            Self::CommitUnknown => 88,
            Self::Serialization => 91,
            Self::Missing => 92,
            Self::CatalogRefused => 93,
            Self::TenantMismatch => 94,
            Self::VersionConflictOrMissing => 95,
            Self::RuntimeConservationMismatch
            | Self::RuntimeDebitMismatch
            | Self::RuntimeTransferMismatch => 96,
            Self::Ack | Self::Absent => return None,
        })
    }
    pub fn description(self) -> &'static str {
        match self {
            Self::Committed => "confirmed committed",
            Self::NoDispatch => "no transaction dispatched",
            Self::BeginFailed => "begin failed before mutation",
            Self::LookupFailed => "lookup failed; rollback confirmed",
            Self::InsertFailed => "scope failed before COMMIT; rollback confirmed",
            Self::RollbackUnconfirmed => "rollback unconfirmed; connection discarded",
            Self::CommitUnknown => "commit outcome unknown; connection discarded",
            Self::Ack => "stage acknowledged; not committed",
            Self::Absent => "optional query returned zero rows; not committed",
            Self::Serialization => "serialization failure; rollback confirmed",
            Self::Missing => "required row missing; rollback confirmed",
            Self::CatalogRefused => {
                "tenant catalog refused before application work; rollback confirmed"
            }
            Self::TenantMismatch => "tenant authority mismatch; rollback confirmed",
            Self::VersionConflictOrMissing => "version conflict or missing row; rollback confirmed",
            Self::RuntimeDebitMismatch => "runtime debit validation mismatch; rollback confirmed",
            Self::RuntimeTransferMismatch => {
                "runtime transfer validation mismatch; rollback confirmed"
            }
            Self::RuntimeConservationMismatch => {
                "runtime conservation validation mismatch; rollback confirmed"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Ordered,
    Tenant,
    Outbox,
    Update,
    Version,
    Verified,
    VerifiedPair,
    VerifiedVersion,
    VerifiedRow,
    VerifiedConservation,
    CheckedConservation,
    Input,
    InputComputed,
    InputVerified,
    InputVerifiedPair,
    InputRelational,
    InputRelationalRow,
    InputRelationalTransfer,
    InputRead,
    InputOptionalRead,
    InputRecordRead,
    InputNullableRecordRead,
}
impl Profile {
    pub fn for_app(app: &OrderedApplication) -> Self {
        if app.is_nullable_record() {
            Self::InputNullableRecordRead
        } else if app.record_shape().is_some() {
            Self::InputRecordRead
        } else if app.is_optional_read() {
            Self::InputOptionalRead
        } else if app.read_result().is_some() {
            Self::InputRead
        } else if app.input_transfer().is_some() {
            Self::InputRelationalTransfer
        } else if app.input_debit().is_some() {
            Self::InputRelationalRow
        } else if app.is_input_relational() {
            Self::InputRelational
        } else if app.second_native_input().is_some() {
            Self::InputVerifiedPair
        } else if app.native_input().is_some() && app.is_verified() {
            Self::InputVerified
        } else if app.native_input().is_some() {
            Self::InputComputed
        } else if app.is_input() {
            Self::Input
        } else if app.is_checked_conservation() {
            Self::CheckedConservation
        } else if app.is_verified_conservation() {
            Self::VerifiedConservation
        } else if app.is_verified_row() {
            Self::VerifiedRow
        } else if app.is_verified_version() {
            Self::VerifiedVersion
        } else if app.is_verified_pair() {
            Self::VerifiedPair
        } else if app.is_verified() {
            Self::Verified
        } else if app.is_version() {
            Self::Version
        } else if app.is_update() {
            Self::Update
        } else if app.is_outbox() {
            Self::Outbox
        } else if app.is_tenant() {
            Self::Tenant
        } else {
            Self::Ordered
        }
    }
    fn request_magic(self) -> &'static [u8; 8] {
        match self {
            Self::Ordered => b"XEOQ0007",
            Self::Tenant => b"XEOQ0008",
            Self::Outbox => b"XEOQ0009",
            Self::Update => b"XEOQ0010",
            Self::Version => b"XEOQ0011",
            Self::Verified => b"XEOQ0012",
            Self::VerifiedPair => b"XEOQ0013",
            Self::VerifiedVersion => b"XEOQ0014",
            Self::VerifiedRow => b"XEOQ0015",
            Self::VerifiedConservation => b"XEOQ0016",
            Self::CheckedConservation => b"XEOQ0017",
            Self::Input => b"XEOQ0018",
            Self::InputComputed => b"XEOQ0019",
            Self::InputVerified => b"XEOQ0020",
            Self::InputVerifiedPair => b"XEOQ0021",
            Self::InputRelational => b"XEOQ0022",
            Self::InputRelationalRow => b"XEOQ0023",
            Self::InputRelationalTransfer => b"XEOQ0024",
            Self::InputRead => b"XEOQ0025",
            Self::InputOptionalRead => b"XEOQ0026",
            Self::InputRecordRead => b"XEOQ0027",
            Self::InputNullableRecordRead => b"XEOQ0028",
        }
    }
    fn response_magic(self) -> &'static [u8; 8] {
        match self {
            Self::Ordered => b"XEOR0007",
            Self::Tenant => b"XEOR0008",
            Self::Outbox => b"XEOR0009",
            Self::Update => b"XEOR0010",
            Self::Version => b"XEOR0011",
            Self::Verified => b"XEOR0012",
            Self::VerifiedPair => b"XEOR0013",
            Self::VerifiedVersion => b"XEOR0014",
            Self::VerifiedRow => b"XEOR0015",
            Self::VerifiedConservation => b"XEOR0016",
            Self::CheckedConservation => b"XEOR0017",
            Self::Input => b"XEOR0018",
            Self::InputComputed => b"XEOR0019",
            Self::InputVerified => b"XEOR0020",
            Self::InputVerifiedPair => b"XEOR0021",
            Self::InputRelational => b"XEOR0022",
            Self::InputRelationalRow => b"XEOR0023",
            Self::InputRelationalTransfer => b"XEOR0024",
            Self::InputRead => b"XEOR0025",
            Self::InputOptionalRead => b"XEOR0026",
            Self::InputRecordRead => b"XEOR0027",
            Self::InputNullableRecordRead => b"XEOR0028",
        }
    }
}
pub fn request(plan: &[u8; 32], step: usize, words: [u64; WORDS]) -> [u8; REQUEST_BYTES] {
    request_for(Profile::Ordered, plan, step, words)
}
pub fn request_for(
    profile: Profile,
    plan: &[u8; 32],
    step: usize,
    words: [u64; WORDS],
) -> [u8; REQUEST_BYTES] {
    let mut b = [0; REQUEST_BYTES];
    b[..8].copy_from_slice(profile.request_magic());
    b[8..40].copy_from_slice(plan);
    b[40..48].copy_from_slice(&(step as u64).to_le_bytes());
    for (i, w) in words.iter().enumerate() {
        b[48 + i * 8..56 + i * 8].copy_from_slice(&w.to_le_bytes())
    }
    b
}
pub fn parse_request(
    plan: &[u8; 32],
    step: usize,
    frame: &[u8],
    dynamic: &[bool; WORDS],
) -> Option<[u64; WORDS]> {
    parse_request_for(Profile::Ordered, plan, step, frame, dynamic)
}
pub fn parse_request_for(
    profile: Profile,
    plan: &[u8; 32],
    step: usize,
    frame: &[u8],
    dynamic: &[bool; WORDS],
) -> Option<[u64; WORDS]> {
    if frame.len() != REQUEST_BYTES {
        return None;
    }
    let mut words = [0; WORDS];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u64::from_le_bytes(frame[48 + i * 8..56 + i * 8].try_into().ok()?);
        if !dynamic[i] && *w != 0 {
            return None;
        }
    }
    if frame != request_for(profile, plan, step, words) {
        return None;
    }
    Some(words)
}
pub fn response(plan: &[u8; 32], step: usize, status: Status, word: u64) -> [u8; RESPONSE_BYTES] {
    response_for(Profile::Ordered, plan, step, status, word)
}
pub fn response_for(
    profile: Profile,
    plan: &[u8; 32],
    step: usize,
    status: Status,
    word: u64,
) -> [u8; RESPONSE_BYTES] {
    assert!(word == 0 || status == Status::Ack);
    let mut b = [0; RESPONSE_BYTES];
    b[..8].copy_from_slice(profile.response_magic());
    b[8..40].copy_from_slice(plan);
    b[40..48].copy_from_slice(&(step as u64).to_le_bytes());
    b[48..56].copy_from_slice(&(status as u64).to_le_bytes());
    b[56..].copy_from_slice(&word.to_le_bytes());
    b
}
pub const RECORD_RESPONSE_BYTES: usize = 88;
pub fn record_response(plan: &[u8; 32], step: usize, status: Status, words: [u64; 4]) -> [u8; 88] {
    assert!(status == Status::Ack || words == [0; 4]);
    let mut b = [0; 88];
    b[..64].copy_from_slice(&response_for(
        Profile::InputRecordRead,
        plan,
        step,
        status,
        words[0],
    ));
    for (i, w) in words[1..].iter().enumerate() {
        b[64 + i * 8..72 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}
pub const NULLABLE_RECORD_RESPONSE_BYTES: usize = 104;
pub fn nullable_record_response(
    plan: &[u8; 32],
    step: usize,
    status: Status,
    words: [u64; 6],
) -> [u8; 104] {
    assert!(status == Status::Ack || words == [0; 6]);
    let mut b = [0; 104];
    b[..64].copy_from_slice(&response_for(
        Profile::InputNullableRecordRead,
        plan,
        step,
        status,
        words[0],
    ));
    for (i, w) in words[1..].iter().enumerate() {
        b[64 + i * 8..72 + i * 8].copy_from_slice(&w.to_le_bytes());
    }
    b
}
pub fn integer_word(i: Integer, w: u64) -> Option<i128> {
    let v = if i.signed {
        (w as i64) as i128
    } else {
        w as i128
    };
    i.contains(v).then_some(v)
}
fn canonical(s: &mut String, i: Integer, reg: &str) {
    assert!(reg == "r14" || reg == "rax");
    if i.bits == 64 {
        return;
    }
    let narrow = match (reg, i.bits) {
        ("r14", 8) => "r14b",
        ("r14", 16) => "r14w",
        ("r14", 32) => "r14d",
        ("rax", 8) => "al",
        ("rax", 16) => "ax",
        ("rax", 32) => "eax",
        _ => unreachable!(),
    };
    let op = if i.signed {
        if i.bits == 32 {
            "movsxd"
        } else {
            "movsx"
        }
    } else {
        "movzx"
    };
    if !i.signed && i.bits == 32 {
        writeln!(s, "  mov r10d,{narrow}").unwrap()
    } else {
        writeln!(s, "  {op} r10,{narrow}").unwrap()
    }
    writeln!(s, "  cmp {reg},r10\n  jne .Lprotocol_fail").unwrap();
}
pub fn generate(app: &OrderedApplication, plan: &[u8; 32]) -> String {
    let reply_bytes = if app.is_nullable_record() {
        104
    } else if app.record_shape().is_some() {
        88
    } else {
        64
    };
    let record_stride = if app.is_nullable_record() { 48 } else { 32 };
    let profile = Profile::for_app(app);
    let mut s = String::from(
        r#".intel_syntax noprefix
.section .text
.global _start
.type _start,@function
_start:
  and rsp,-16
  xor edi,edi
  xor r14d,r14d
  call .Lcheck_pipe
  mov edi,1
  mov r14d,1
  call .Lcheck_pipe
  mov eax,436
  mov edi,2
  mov esi,-1
  xor edx,edx
  syscall
  test rax,rax
  jne .Lstartup_fail
  mov eax,157
  mov edi,38
  mov esi,1
  xor edx,edx
  xor r10d,r10d
  xor r8d,r8d
  xor r9d,r9d
  syscall
  test rax,rax
  jne .Lstartup_fail
"#,
    );
    s.push_str(crate::x86_startup::PERSONALITY_GUARD);
    s.push_str(
        r#"  mov eax,157
  mov edi,22
  mov esi,2
  lea rdx,[rip+.Lfilter_program]
  xor r10d,r10d
  xor r8d,r8d
  xor r9d,r9d
  syscall
  test rax,rax
  jne .Lstartup_fail
.Lsandboxed:
  xor r12d,r12d
  call .Lprepare
  call .Lexchange
"#,
    );
    if app.native_input().is_some() {
        s.push_str("  cmp r13,7\n  je .Lactions\n  test r14,r14\n  jne .Lprotocol_fail\n");
    } else {
        s.push_str("  test r14,r14\n  jne .Lprotocol_fail\n  cmp r13,7\n  je .Lactions\n");
    }
    s.push_str(
        r#"  cmp r13,1
  je .Lterminal_failure
  cmp r13,2
  je .Lterminal_failure
  cmp r13,5
  je .Lterminal_failure
"#,
    );
    if app.is_tenant() {
        s.push_str("  cmp r13,13\n  je .Lterminal_failure\n");
    }
    s.push_str("  jmp .Lprotocol_fail\n.Lactions:\n");
    if let Some(index) = app.native_input() {
        let Scalar::Integer(i) = app.inputs()[index].ty.scalar else {
            unreachable!()
        };
        canonical(&mut s, i, "r14");
        s.push_str("  mov [rip+.Lslots],r14\n");
    }
    if let Some(index) = app.second_native_input() {
        let Scalar::Integer(i) = app.inputs()[index].ty.scalar else {
            unreachable!()
        };
        s.push_str("  mov r12d,256\n  call .Lprepare\n  call .Lexchange\n  cmp r13,7\n  jne .Lprotocol_fail\n");
        canonical(&mut s, i, "r14");
        s.push_str("  mov [rip+.Lslots+8],r14\n");
    }
    let mismatch = if app.is_tenant() {
        "  cmp r13,14\n  je .Lterminal_failure\n"
    } else {
        ""
    };
    for (a, action) in app.actions().iter().enumerate() {
        match *action {
            OrderedAction::Calculate {
                function,
                input,
                second,
                output,
            } => {
                if app.record_handler(function) {
                    writeln!(
                        s,
                        "  lea rdi,[rip+.Lrecord_slots+{}]\n  call .Lfn{}",
                        input * record_stride,
                        function
                    )
                    .unwrap();
                } else if app.optional_handler(function) {
                    writeln!(s,"  sub rsp,16\n  mov rax,[rip+.Loptional_tags+{}]\n  mov [rsp],rax\n  mov rax,[rip+.Lslots+{}]\n  mov [rsp+8],rax\n  mov rdi,rsp\n  call .Lfn{}\n  add rsp,16",input*8,input*8,function).unwrap();
                } else {
                    if let Some(slot) = second {
                        writeln!(s, "  mov rsi,[rip+.Lslots+{}]", slot * 8).unwrap();
                    }
                    writeln!(
                        s,
                        "  mov rdi,[rip+.Lslots+{}]\n  call .Lfn{} ",
                        input * 8,
                        function
                    )
                    .unwrap();
                }
                let Scalar::Integer(i) = app.slots()[output].scalar else {
                    unreachable!()
                };
                canonical(&mut s, i, "rax");
                writeln!(s, "  mov [rip+.Lslots+{}],rax", output * 8).unwrap();
            }
            OrderedAction::Database(index) => {
                let step = &app.steps()[index];
                writeln!(s, "  mov r12d,{}\n  call .Lprepare", index + 1).unwrap();
                for (i, arg) in step.arguments().iter().enumerate() {
                    if let OrderedArgument::Slot(slot) = arg {
                        writeln!(
                            s,
                            "  mov rax,[rip+.Lslots+{}]\n  mov [rip+.Lrequest+{}],rax",
                            slot * 8,
                            48 + i * 8
                        )
                        .unwrap()
                    }
                }
                s.push_str("  call .Lexchange\n");
                let runtime_mismatch =
                    if app.input_transfer().is_some() && (2..=9).contains(&(index + 1)) {
                        "  cmp r13,18\n  je .Lterminal_failure\n"
                    } else if app.input_debit().is_some() && (2..=5).contains(&(index + 1)) {
                        "  cmp r13,17\n  je .Lterminal_failure\n"
                    } else if app.checked_conservation().is_some_and(|spec| {
                        spec.legs().iter().any(|leg| {
                            [
                                leg.old_balance_step(),
                                leg.old_version_step(),
                                leg.cas_step(),
                                leg.readback_step(),
                            ]
                            .contains(&(index + 1))
                        })
                    }) {
                        "  cmp r13,16\n  je .Lterminal_failure\n"
                    } else {
                        ""
                    };
                if step.kind() == OrderedKind::Lookup {
                    let optional = app.read_step_optional(index);
                    if optional {
                        writeln!(s, "  cmp r13,19\n  je .Loptional_absent{a}").unwrap();
                    }
                    writeln!(s,"  cmp r13,7\n  je .Lack{a}\n  test r14,r14\n  jne .Lprotocol_fail\n  cmp r13,3\n  je .Lterminal_failure\n  cmp r13,5\n  je .Lterminal_failure\n  cmp r13,11\n  je .Lterminal_failure\n  cmp r13,12\n  je .Lterminal_failure\n{mismatch}{runtime_mismatch}  jmp .Lprotocol_fail\n.Lack{a}:").unwrap();
                    let slot = step.result_slot().unwrap();
                    if app.read_step_record(index) {
                        let shape = app.record_shape().unwrap();
                        let mut n = 0;
                        for f in &shape.fields {
                            let Scalar::Integer(i) = f.ty.scalar else {
                                unreachable!()
                            };
                            if f.nullable {
                                writeln!(s,"  mov r14,[rip+.Lresponse+{}]\n  cmp r14,1\n  je .Lrecord_some{a}_{n}\n  test r14,r14\n  jne .Lprotocol_fail\n  cmp QWORD PTR [rip+.Lresponse+{}],0\n  jne .Lprotocol_fail\n.Lrecord_some{a}_{n}:\n  mov [rip+.Lrecord_slots+{}],r14",56+n*8,64+n*8,slot*record_stride+n*8).unwrap();
                                n += 1;
                            }
                            writeln!(s, "  mov r14,[rip+.Lresponse+{}]", 56 + n * 8).unwrap();
                            canonical(&mut s, i, "r14");
                            writeln!(
                                s,
                                "  mov [rip+.Lrecord_slots+{}],r14",
                                slot * record_stride + n * 8
                            )
                            .unwrap();
                            n += 1;
                        }
                        continue;
                    }
                    let Scalar::Integer(i) = app.slots()[slot].scalar else {
                        unreachable!()
                    };
                    canonical(&mut s, i, "r14");
                    writeln!(s, "  mov [rip+.Lslots+{}],r14", slot * 8).unwrap();
                    if optional {
                        writeln!(s,"  mov QWORD PTR [rip+.Loptional_tags+{}],1\n  jmp .Loptional_done{a}\n.Loptional_absent{a}:\n  test r14,r14\n  jne .Lprotocol_fail\n  mov QWORD PTR [rip+.Lslots+{}],0\n  mov QWORD PTR [rip+.Loptional_tags+{}],0\n.Loptional_done{a}:",slot*8,slot*8,slot*8).unwrap();
                    }
                } else {
                    let conflict = if app.is_version() && step.kind() == OrderedKind::Update {
                        "  cmp r13,15\n  je .Lterminal_failure\n"
                    } else {
                        ""
                    };
                    writeln!(s,"  test r14,r14\n  jne .Lprotocol_fail\n  cmp r13,7\n  je .Lack{a}\n  cmp r13,4\n  je .Lterminal_failure\n  cmp r13,5\n  je .Lterminal_failure\n  cmp r13,11\n  je .Lterminal_failure\n{mismatch}{conflict}{runtime_mismatch}  jmp .Lprotocol_fail\n.Lack{a}:").unwrap();
                }
            }
        }
    }
    if let Some(slot) = app.read_result() {
        writeln!(s,"  mov r12d,{}\n  call .Lprepare\n  mov rax,[rip+.Lslots+{}]\n  mov [rip+.Lrequest+48],rax\n  call .Lexchange",app.steps().len()+1,slot*8).unwrap();
    } else {
        writeln!(
            s,
            "  mov r12d,{}\n  call .Lprepare\n  call .Lexchange",
            app.steps().len() + 1
        )
        .unwrap();
    }
    s.push_str(
        r#"  test r14,r14
  jne .Lprotocol_fail
  cmp r13,0
  je .Lterminal_status
  cmp r13,4
  je .Lterminal_status
  cmp r13,5
  je .Lterminal_status
  cmp r13,6
  je .Lterminal_status
"#,
    );
    if app.input_transfer().is_some() {
        s.push_str("  cmp r13,18\n  je .Lterminal_status\n");
    }
    if app.input_debit().is_some() {
        s.push_str("  cmp r13,17\n  je .Lterminal_status\n");
    }
    if app.is_checked_conservation() {
        s.push_str("  cmp r13,16\n  je .Lterminal_status\n");
    }
    s.push_str(
        r#"  jmp .Lprotocol_fail
.Lterminal_failure:
  call .Lclose_request
.Lterminal_status:
  call .Lreply_eof
  xor edi,edi
  cmp r13,0
  je .Lexit
  cmp r13,11
  je .Lserialization
  cmp r13,12
  je .Lmissing
"#,
    );
    if app.is_tenant() {
        s.push_str("  cmp r13,13\n  je .Lcatalog_refused\n  cmp r13,14\n  je .Ltenant_mismatch\n");
    }
    if app.is_version() {
        s.push_str("  cmp r13,15\n  je .Lversion_conflict\n");
    }
    if app.input_transfer().is_some() {
        s.push_str("  cmp r13,18\n  je .Lruntime_transfer_mismatch\n");
    }
    if app.input_debit().is_some() {
        s.push_str("  cmp r13,17\n  je .Lruntime_debit_mismatch\n");
    }
    if app.is_checked_conservation() {
        s.push_str("  cmp r13,16\n  je .Lruntime_conservation_mismatch\n");
    }
    s.push_str(
        r#"  lea edi,[r13+82]
  jmp .Lexit
.Lserialization:
  mov edi,91
  jmp .Lexit
.Lmissing:
  mov edi,92
  jmp .Lexit
"#,
    );
    if app.is_tenant() {
        s.push_str(".Lcatalog_refused:\n  mov edi,93\n  jmp .Lexit\n.Ltenant_mismatch:\n  mov edi,94\n  jmp .Lexit\n");
    }
    if app.is_version() {
        s.push_str(".Lversion_conflict:\n  mov edi,95\n  jmp .Lexit\n");
    }
    if app.input_transfer().is_some() {
        s.push_str(".Lruntime_transfer_mismatch:\n  mov edi,96\n  jmp .Lexit\n");
    }
    if app.input_debit().is_some() {
        s.push_str(".Lruntime_debit_mismatch:\n  mov edi,96\n  jmp .Lexit\n");
    }
    if app.is_checked_conservation() {
        s.push_str(".Lruntime_conservation_mismatch:\n  mov edi,96\n  jmp .Lexit\n");
    }
    if app.is_verified()
        && app
            .calculations()
            .iter()
            .any(|h| h.proof().is_some_and(|p| p.has_requires))
    {
        s.push_str(".Lcontract_fail:\n  mov edi,78\n  jmp .Lexit\n");
    }
    s.push_str(
        r#".Larithmetic_fail:
  mov edi,70
  jmp .Lexit
.Lprepare:
  mov [rip+.Lrequest+40],r12
  cld
  xor eax,eax
  mov ecx,16
  lea rdi,[rip+.Lrequest+48]
  rep stosq
  ret
.Lexchange:
  mov eax,1
  mov edi,1
  lea rsi,[rip+.Lrequest]
  mov edx,176
  syscall
  cmp rax,176
  jne .Lprotocol_fail
"#,
    );
    if app.second_native_input().is_some() {
        s.push_str("  cmp r12,256\n  je .Lawait_reply\n");
    }
    writeln!(
        s,
        "  cmp r12,{}\n  jb .Lawait_reply\n  jne .Lprotocol_fail\n  call .Lclose_request",
        app.steps().len() + 1
    )
    .unwrap();
    write!(
        s,
        r#".Lawait_reply:
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,{reply_bytes}
  syscall
  cmp rax,{reply_bytes}
  jne .Lprotocol_fail
  cld
  lea rsi,[rip+.Lresponse]
  lea rdi,[rip+.Lreply_prefix]
  mov ecx,5
  repe cmpsq
  jne .Lprotocol_fail
  cmp [rip+.Lresponse+40],r12
  jne .Lprotocol_fail
  mov r13,[rip+.Lresponse+48]
  mov r14,[rip+.Lresponse+56]
"#
    )
    .unwrap();
    if let Some(shape) = app.record_shape() {
        s.push_str("  cmp r13,7\n  jne .Lrecord_padding\n");
        for i in 0..app.steps().len() {
            if app.read_step_record(i) {
                writeln!(s, "  cmp r12,{}\n  je .Lrecord_ack_padding", i + 1).unwrap();
            }
        }
        s.push_str(".Lrecord_padding:\n");
        for i in 1..shape.words() {
            writeln!(
                s,
                "  cmp QWORD PTR [rip+.Lresponse+{}],0\n  jne .Lprotocol_fail",
                56 + i * 8
            )
            .unwrap();
        }
        s.push_str(".Lrecord_ack_padding:\n");
        for i in shape.words()..(reply_bytes - 56) / 8 {
            writeln!(
                s,
                "  cmp QWORD PTR [rip+.Lresponse+{}],0\n  jne .Lprotocol_fail",
                56 + i * 8
            )
            .unwrap();
        }
    }
    write!(
        s,
        r#"  ret
.Lclose_request:
  mov eax,3
  mov edi,1
  syscall
  test rax,rax
  jne .Lprotocol_fail
  ret
.Lreply_eof:
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,{reply_bytes}
  syscall
  test rax,rax
  jne .Lprotocol_fail
  ret
.Lwait_response:
  mov WORD PTR [rip+.Lpollfd+6],0
  mov eax,7
  lea rdi,[rip+.Lpollfd]
  mov esi,1
  mov edx,30000
  syscall
  cmp rax,1
  jne .Lprotocol_fail
  test WORD PTR [rip+.Lpollfd+6],0x11
  jz .Lprotocol_fail
  ret
.Lcheck_pipe:
  mov eax,72
  mov esi,3
  xor edx,edx
  syscall
  test rax,rax
  js .Lstartup_fail
  and eax,0x803
  cmp eax,r14d
  jne .Lstartup_fail
  mov eax,5
  lea rsi,[rip+.Lstat]
  syscall
  test rax,rax
  jne .Lstartup_fail
  mov eax,DWORD PTR [rip+.Lstat+24]
  and eax,0xf000
  cmp eax,0x1000
  jne .Lstartup_fail
  ret
.Lprotocol_fail:
  mov edi,81
  jmp .Lexit
.Lstartup_fail:
  mov edi,125
.Lexit:
  mov eax,60
  syscall
  ud2
.section .rodata
.balign 8
"#
    )
    .unwrap();
    fn bytes(s: &mut String, b: &[u8]) {
        writeln!(
            s,
            "  .byte {}",
            b.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")
        )
        .unwrap()
    }
    s.push_str(".Lreply_prefix:\n");
    bytes(
        &mut s,
        &response_for(profile, plan, 0, Status::Ack, 0)[..40],
    );
    s.push_str(".balign 8\n.Lfilter:\n");
    let mut n = 0;
    fn emit(s: &mut String, n: &mut usize, code: u16, jt: u8, jf: u8, k: &str) {
        writeln!(s, "  .short {code}\n  .byte {jt},{jf}\n  .long {k}").unwrap();
        *n += 1;
    }
    fn exact(s: &mut String, n: &mut usize, arg: usize, v: &str) {
        let off = 16 + 8 * arg;
        emit(s, n, 0x20, 0, 0, &(off + 4).to_string());
        emit(s, n, 0x15, 1, 0, "0");
        emit(s, n, 6, 0, 0, "0x80000000");
        emit(s, n, 0x20, 0, 0, &off.to_string());
        emit(s, n, 0x15, 1, 0, v);
        emit(s, n, 6, 0, 0, "0x80000000");
    }
    fn allow(s: &mut String, n: &mut usize, nr: u32, args: &[&str]) {
        emit(s, n, 0x15, 0, (args.len() * 6 + 1) as u8, &nr.to_string());
        for (a, v) in args.iter().enumerate() {
            exact(s, n, a, v);
        }
        emit(s, n, 6, 0, 0, "0x7fff0000");
    }
    emit(&mut s, &mut n, 0x20, 0, 0, "4");
    emit(&mut s, &mut n, 0x15, 1, 0, "0xc000003e");
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    emit(&mut s, &mut n, 0x20, 0, 0, "0");
    allow(&mut s, &mut n, 1, &["1", ".Lrequest", "176"]);
    allow(&mut s, &mut n, 3, &["1"]);
    allow(
        &mut s,
        &mut n,
        0,
        &["0", ".Lresponse", &reply_bytes.to_string()],
    );
    allow(&mut s, &mut n, 7, &[".Lpollfd", "1", "30000"]);
    allow(&mut s, &mut n, 60, &[]);
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    writeln!(s,".balign 8\n.Lfilter_program:\n  .short {n}\n  .zero 6\n  .quad .Lfilter\n.section .data\n.balign 8\n.Lpollfd: .long 0\n.short 1,0\n.section .bss\n.balign 8\n.Lresponse: .zero {reply_bytes}\n.Lstat: .zero 144\n.Lslots: .zero 256\n.section .note.GNU-stack,\"\",@progbits").unwrap();
    if app.record_shape().is_some() {
        writeln!(
            s,
            "\n.section .bss\n.balign 8\n.Lrecord_slots: .zero {}",
            32 * record_stride
        )
        .unwrap();
    }
    if app.is_optional_read() {
        s.push_str("\n.section .bss\n.balign 8\n.Loptional_tags: .zero 256\n");
    }
    s.push_str("\n.section .data\n.balign 8\n.Lrequest:\n");
    bytes(&mut s, &request_for(profile, plan, 0, [0; WORDS]));
    s.push_str(&crate::codegen::db_calculation_fragments(
        app.calculations(),
    ));
    s
}
