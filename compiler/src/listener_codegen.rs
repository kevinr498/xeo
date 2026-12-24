//! Native, trusted one-shot loopback server. The only application input is
//! a validated compile-time port and immutable payload. No foreign runtime.
use crate::ir::Listener;
use std::fmt::Write;

pub fn generate(listener: &Listener) -> String {
    let mut out = String::from(
        r#".intel_syntax noprefix
.section .text
.global _start
.type _start, @function
_start:
  and rsp, -16
  mov eax, 157
  mov edi, 38
  mov esi, 1
  xor edx, edx
  xor r10d, r10d
  xor r8d, r8d
  xor r9d, r9d
  syscall
  test rax, rax
  jne .Lstartup_fail
"#,
    );
    out.push_str(crate::x86_startup::PERSONALITY_GUARD);
    for fd in 0..3 {
        writeln!(out,"  mov eax, 72\n  mov edi, {fd}\n  mov esi, 1\n  xor edx, edx\n  syscall\n  test rax, rax\n  js .Lstartup_fail").unwrap();
    }
    out.push_str(
        r#"  mov eax, 436
  mov edi, 3
  mov esi, -1
  xor edx, edx
  syscall
  test rax, rax
  jne .Lstartup_fail
  mov eax, 41
  mov edi, 2
  mov esi, 0x80801
  xor edx, edx
  syscall
  cmp rax, 3
  jne .Lstartup_fail
  mov eax, 49
  mov edi, 3
  lea rsi, [rip + .Laddress]
  mov edx, 16
  syscall
  test rax, rax
  jne .Lstartup_fail
  mov eax, 50
  mov edi, 3
  mov esi, 1
  syscall
  test rax, rax
  jne .Lstartup_fail
  mov eax, 157
  mov edi, 22
  mov esi, 2
  lea rdx, [rip + .Lseccomp_program]
  xor r10d, r10d
  xor r8d, r8d
  xor r9d, r9d
  syscall
  test rax, rax
  jne .Lstartup_fail
  # No application code or arbitrary syscall execution beyond this point.
.Laccept_next:
  mov eax, 7
  lea rdi, [rip + .Lpollfd]
  mov esi, 1
  mov edx, 5000
  syscall
  cmp rax, 1
  jne .Lwait_fail
  test WORD PTR [rip + .Lpollfd + 6], 1
  jz .Lwait_fail
  mov eax, 288
  mov edi, 3
  xor esi, esi
  xor edx, edx
  mov r10d, 0x80800
  syscall
  cmp rax, 4
  jne .Lwait_fail
"#,
    );
    let site = !listener.site_assets.is_empty();
    let site_responses=listener.site_assets.iter().map(|asset|format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",asset.mime,asset.payload.len(),asset.payload)).collect::<Vec<_>>();
    let payload = if listener.text_query || listener.uint_query() {
        String::new()
    } else if site {
        site_responses[0].clone()
    } else if listener.http {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/{}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", if listener.asset_name.is_some() {"html"} else {"plain"}, listener.payload.len(), listener.payload)
    } else {
        listener.payload.clone()
    };
    if listener.http {
        writeln!(
            out,
            ".set .Lhttp_asset, {}",
            usize::from(listener.asset_name.is_some() || site)
        )
        .unwrap();
        writeln!(
            out,
            ".set .Lhttp_many, {}",
            usize::from(listener.connection_budget.is_some())
        )
        .unwrap();
        writeln!(out, ".set .Lhttp_site, {}", usize::from(site)).unwrap();
        if listener.uint_json {
            out.push_str(include_str!("http_json_post_receive.S"));
            out.push_str(include_str!("http_json_post_headers.S"));
            if listener.uint_json_pair {
                out.push_str("  cmp eax,20\n  jb .Lhttp_bad\n  cmp eax,58\n  ja .Lhttp_bad\n");
            } else {
                out.push_str(include_str!("http_json_post_single_range.S"));
            }
            out.push_str(include_str!("http_json_post_progress.S"));
            if listener.uint_json_pair {
                out.push_str(include_str!("http_json_post_pair_body.S"));
            } else {
                out.push_str(include_str!("http_json_post_single_body.S"));
                out.push_str(include_str!("http_uint_response_shared.S"));
            }
            out.push_str(include_str!("http_uint_result_shared.S"));
        } else {
            out.push_str(include_str!("http_receive.S"));
            if listener.uint_query() {
                out.push_str(include_str!("http_uint_query_route.S"));
            } else if listener.text_query {
                out.push_str(include_str!("http_text_query_route.S"));
            } else {
                out.push_str(include_str!("http_route.S"));
            }
            out.push_str(include_str!("http_headers.S"));
            if listener.uint_query() {
                out.push_str(include_str!("http_uint_query_response.S"));
                out.push_str(include_str!("http_uint_response_shared.S"));
                out.push_str(include_str!("http_uint_result_shared.S"));
            } else if listener.text_query {
                out.push_str(include_str!("http_text_query_response.S"));
            } else {
                out.push_str(include_str!("http_response_static.S"));
            }
        }
        out.push_str(include_str!("http_send.S"));
    } else {
        out.push_str("  mov eax, 44\n  mov edi, 4\n  lea rsi, [rip + .Lpayload]\n");
        writeln!(out,"  mov edx, {}\n  mov r10d, 0x4000\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n  cmp rax, {}\n  jne .Lsend_fail",payload.len(),payload.len()).unwrap();
    }
    out.push_str(
        r#"  xor edi, edi
  jmp .Lexit
.Lstartup_fail:
  mov edi, 125
  jmp .Lexit
.Lwait_fail:
  mov edi, 75
  jmp .Lexit
.Lsend_fail:
  mov edi, 74
"#,
    );
    if listener.uint_query() {
        out.push_str("  jmp .Lexit\n.Larithmetic_fail:\n  mov edi, 70\n  jmp .Lexit\n");
    }
    out.push_str(".Lexit:\n");
    if listener.text_query || listener.uint_query() {
        // Best-effort clear only private per-request buffers before exit.
        out.push_str("  mov r8d, edi\n  cld\n  lea rdi, [rip + .Lrequest]\n  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n  xor eax, eax\n  rep stosb\n  mov edi, r8d\n");
    }
    out.push_str(
        r#"  mov eax, 60
  syscall
  ud2
.section .rodata
.balign 8
.Laddress:
  .short 2
"#,
    );
    writeln!(
        out,
        "  .byte {}, {}, 127, 0, 0, 1\n  .zero 8\n.balign 8\n.Lpayload:",
        listener.port >> 8,
        listener.port & 255
    )
    .unwrap();
    for chunk in payload.as_bytes().chunks(32) {
        writeln!(
            out,
            "  .byte {}",
            chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
        .unwrap();
    }
    if site {
        for (i, response) in site_responses.iter().enumerate().skip(1) {
            writeln!(out, ".Lsite_response_{i}:").unwrap();
            for chunk in response.as_bytes().chunks(32) {
                writeln!(
                    out,
                    "  .byte {}",
                    chunk
                        .iter()
                        .map(u8::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
                .unwrap();
            }
        }
        for (i, asset) in listener.site_assets.iter().enumerate() {
            // Source validation admits only ASCII safe route characters.
            let line = format!("GET {} HTTP/1.1\r\n", asset.route);
            writeln!(out, ".Lsite_line_{i}:").unwrap();
            for chunk in line.as_bytes().chunks(32) {
                writeln!(
                    out,
                    "  .byte {}",
                    chunk
                        .iter()
                        .map(u8::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
                .unwrap();
            }
        }
        out.push_str(".balign 8\n.Lsite_route_table:\n");
        for (i, (asset, response)) in listener.site_assets.iter().zip(&site_responses).enumerate() {
            let label = if i == 0 {
                ".Lpayload".to_owned()
            } else {
                format!(".Lsite_response_{i}")
            };
            let line_len = format!("GET {} HTTP/1.1\r\n", asset.route).len();
            writeln!(
                out,
                "  .quad .Lsite_line_{i}, {line_len}, {label}, {}",
                response.len()
            )
            .unwrap();
        }
    }
    if listener.http {
        writeln!(out, ".set .Lresponse_len, {}", payload.len()).unwrap();
        out.push_str(".Lrequest_line:\n  .ascii \"GET / HTTP/1.1\\r\\n\"\n.Lheader_user_agent:\n  .ascii \"user-agent\"\n.Lheader_connection:\n  .ascii \"connection\"\n.Lheader_accept:\n  .ascii \"accept\"\n.Lhost_table:\n");
        for host in [
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            format!("localhost:{}", listener.port),
            format!("127.0.0.1:{}", listener.port),
        ] {
            writeln!(out, "  .long {}\n  .ascii \"{host}\"", host.len()).unwrap();
        }
    }
    out.push_str(".balign 8\n.Lseccomp_filter:\n");
    // Exact classic BPF: check native architecture, then syscall number.
    // Each allowed non-exit syscall compares both halves of each specified
    // argument. Symbolic pointers use checked static 32-bit relocations and
    // require high half zero. A nonmatching syscall falls through to next
    // dispatch; a mismatching argument immediately kills the process.
    let mut count = 0usize;
    fn emit(out: &mut String, count: &mut usize, code: u16, jt: u8, jf: u8, k: &str) {
        writeln!(out, "  .short {code}\n  .byte {jt}, {jf}\n  .long {k}").unwrap();
        *count += 1;
    }
    fn allow(out: &mut String, count: &mut usize, nr: u32, args: &[(usize, &str)]) {
        let body = args
            .iter()
            .map(|(_, v)| match *v {
                "500|5000" => 7,
                "1..2048" => 8,
                _ => 6,
            })
            .sum::<usize>()
            + 1;
        emit(
            out,
            count,
            0x15,
            0,
            u8::try_from(body).unwrap(),
            &nr.to_string(),
        );
        for (arg, value) in args {
            let offset = 16 + 8 * arg;
            emit(out, count, 0x20, 0, 0, &(offset + 4).to_string());
            emit(out, count, 0x15, 1, 0, "0");
            emit(out, count, 0x06, 0, 0, "0x80000000");
            emit(out, count, 0x20, 0, 0, &offset.to_string());
            match *value {
                "500|5000" => {
                    emit(out, count, 0x15, 2, 0, "500");
                    emit(out, count, 0x15, 1, 0, "5000");
                    emit(out, count, 0x06, 0, 0, "0x80000000");
                }
                "1..2048" => {
                    emit(out, count, 0x15, 0, 1, "0");
                    emit(out, count, 0x06, 0, 0, "0x80000000");
                    emit(out, count, 0x25, 0, 1, "2048");
                    emit(out, count, 0x06, 0, 0, "0x80000000");
                }
                _ => {
                    emit(out, count, 0x15, 1, 0, value);
                    emit(out, count, 0x06, 0, 0, "0x80000000");
                }
            }
        }
        emit(out, count, 0x06, 0, 0, "0x7fff0000");
    }
    emit(&mut out, &mut count, 0x20, 0, 0, "4");
    emit(&mut out, &mut count, 0x15, 1, 0, "0xc000003e");
    emit(&mut out, &mut count, 0x06, 0, 0, "0x80000000");
    emit(&mut out, &mut count, 0x20, 0, 0, "0");
    allow(&mut out, &mut count, 60, &[]);
    allow(
        &mut out,
        &mut count,
        7,
        &[
            (0, ".Lpollfd"),
            (1, "1"),
            (2, if listener.http { "500|5000" } else { "5000" }),
        ],
    );
    allow(
        &mut out,
        &mut count,
        288,
        &[(0, "3"), (1, "0"), (2, "0"), (3, "0x80800")],
    );
    if listener.http {
        allow(
            &mut out,
            &mut count,
            45,
            &[
                (0, "4"),
                (1, ".Lrecv_chunk"),
                (2, "512"),
                (3, "0"),
                (4, "0"),
                (5, "0"),
            ],
        );
    }
    let len = payload.len().to_string();
    allow(
        &mut out,
        &mut count,
        44,
        &[
            (0, "4"),
            (
                1,
                if listener.http {
                    ".Lsend_chunk"
                } else {
                    ".Lpayload"
                },
            ),
            (2, if listener.http { "1..2048" } else { &len }),
            (3, "0x4000"),
            (4, "0"),
            (5, "0"),
        ],
    );
    if listener.connection_budget.is_some() {
        allow(&mut out, &mut count, 3, &[(0, "4")]);
    }
    emit(&mut out, &mut count, 0x06, 0, 0, "0x80000000");
    writeln!(
        out,
        ".balign 8\n.Lseccomp_program:\n  .short {count}\n  .zero 6\n  .quad .Lseccomp_filter"
    )
    .unwrap();
    out.push_str(".section .data\n.balign 8\n.Lpollfd:\n  .long 3\n  .short 1\n  .short 0\n");
    if let Some(budget) = listener.connection_budget {
        writeln!(out,".balign 4\n.Lremaining_connections:\n  .long {budget}\n.Lfirst_connection_failure:\n  .long 0").unwrap();
    }
    if listener.http {
        out.push_str(".section .bss\n.balign 8\n.Lrequest:\n  .zero 4096\n.Lrecv_chunk:\n  .zero 512\n.Lsend_chunk:\n  .zero 2048\n");
    }
    if listener.uint_json {
        out.push_str(".Lpost_received: .zero 8\n.Lpost_attempts: .zero 8\n.Lpost_header_end: .zero 8\n.Lpost_length: .zero 8\n.Lpost_expected: .zero 8\n");
    }
    if listener.uint_json_pair {
        out.push_str(".Lpost_left: .zero 8\n");
    }
    if listener.uint_query() {
        out.push_str(".Luint_input_length: .zero 8\n.Luint_digits: .zero 20\n.Luint_digits_end:\n.Luint_response: .zero 2048\n.Luint_response_end:\n.set .Lquery_clear_bytes, .Luint_response_end-.Lrequest\n");
    }
    if listener.text_query {
        out.push_str(".Lquery_encoded_length: .zero 8\n.Lquery_decoded: .zero 128\n.Lquery_escaped: .zero 768\n.Lquery_escaped_end:\n.Lquery_response: .zero 2048\n.Lquery_response_end:\n.set .Lquery_clear_bytes, .Lquery_response_end-.Lrequest\n");
    }
    if site {
        out.push_str(".Lselected_response:\n  .zero 8\n.Lselected_length:\n  .zero 8\n");
    }
    if let Some(handler) = &listener.uint_query_handler {
        if let Some(graph) = handler.graph() {
            out.push_str(&crate::codegen::closed_native_graph_fragment(
                &graph.functions,
            ));
        } else {
            out.push_str(&crate::codegen::closed_native_function_fragment(
                handler.function(),
            ));
        }
    }
    out.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    out
}
