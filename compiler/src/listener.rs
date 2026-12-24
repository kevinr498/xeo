//! First deliberately closed networking entry point. No application instructions
//! can run before provisioning or outside the trusted one-shot serving routine.
use crate::{
    ast,
    diag::{Diagnostic, Result},
    ir,
    manifest::Manifest,
    types::Type,
};
pub fn check(p: &ast::Program, manifest: Option<&Manifest>) -> Result<ir::Program> {
    let fail = |msg: &str| Diagnostic::new("SEC-006", msg, 0..0);
    let approved = manifest
        .and_then(Manifest::tcp_port_approved)
        .ok_or_else(|| {
            fail("import std.net or std.web requires an explicit network.inbound.tcp=[N] manifest grant")
        })?;
    if p.stdout
        || (p.network && p.web)
        || !p.distinct.is_empty()
        || !p.structs.is_empty()
        || !p.enums.is_empty()
        || !p.generic_instances.is_empty()
        || p.functions.len() != 1
    {
        return Err(fail("loopback listener requires only one of import std.net or std.web and one unconditional main serving entry; no other declarations or console import"));
    }
    let f = &p.functions[0];
    if f.name != "main"
        || !f.type_params.is_empty()
        || !f.args.is_empty()
        || f.result.name != "Unit"
        || !f.throws.is_empty()
        || f.body.len() != 1
    {
        return Err(fail(
            "listener main must consist solely of net.serve or web.serve(port, literal_payload)",
        ));
    }
    let ast::StmtKind::Expr(e) = &f.body[0].kind else {
        return Err(fail("listener main requires an unconditional serving call"));
    };
    let ast::ExprKind::Call(name, args) = &e.kind else {
        return Err(fail(
            "listener main requires net.serve or web.serve(port, literal_payload)",
        ));
    };
    let expected = if p.web { "web.serve" } else { "net.serve" };
    if name != expected || args.len() != 2 {
        return Err(fail(
            "listener main requires net.serve or web.serve(port, literal_payload)",
        ));
    }
    let ast::ExprKind::Int(port) = args[0].kind else {
        return Err(fail("listener port must be a static integer literal"));
    };
    if port != i128::from(approved) {
        return Err(fail(
            "listener port must exactly match approved manifest TCP port",
        ));
    }
    let ast::ExprKind::String(payload) = &args[1].kind else {
        return Err(fail("listener payload must be a static String literal"));
    };
    if payload.is_empty() || payload.len() > 1024 {
        return Err(fail("listener payload must contain 1..1024 UTF-8 bytes"));
    }
    Ok(ir::Program {
        stdout: false,
        listener: Some(ir::Listener {
            port: approved,
            payload: payload.clone(),
            http: p.web,
        }),
        functions: vec![ir::Function {
            name: "main".into(),
            args: vec![],
            result: Type::Unit,
            throws: vec![],
            locals: 0,
            scratch: 0,
            arena_slots: vec![],
            body: vec![],
        }],
        main: 0,
    })
}
