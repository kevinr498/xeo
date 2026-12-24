//! First deliberately closed networking entry point. No application instructions
//! can run before provisioning or outside the trusted one-shot serving routine.
use crate::{
    ast,
    diag::{Diagnostic, Result},
    ir,
    manifest::Manifest,
    types::Type,
};
pub fn check(
    p: &ast::Program,
    manifest: Option<&Manifest>,
    mut loader: impl FnMut(&str) -> std::result::Result<String, String>,
    arm_limited: bool,
) -> Result<ir::Program> {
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
        || f.requires.is_some()
        || f.ensures.is_some()
        || f.body.len() != 1
    {
        return Err(fail(
            "listener main must consist solely of net.serve, web.serve, web.serveAsset web.serveAssetMany or web.serveSite",
        ));
    }
    let ast::StmtKind::Expr(e) = &f.body[0].kind else {
        return Err(fail("listener main requires an unconditional serving call"));
    };
    let ast::ExprKind::Call(name, args) = &e.kind else {
        return Err(fail(
            "listener main requires net.serve, web.serve, web.serveAsset web.serveAssetMany or web.serveSite",
        ));
    };
    let expected = if p.web { "web.serve" } else { "net.serve" };
    let many = p.web && name == "web.serveAssetMany";
    let site = p.web && name == "web.serveSite";
    let asset = p.web && (name == "web.serveAsset" || many);
    if arm_limited && (many || site) {
        return Err(Diagnostic::new("TARGET-002","Linux AArch64 supports only one literal HTML asset; sequential and site profiles are unsupported",0..0));
    }
    if (name != expected && !asset && !site)
        || args.len()
            != if site {
                5
            } else if many {
                3
            } else {
                2
            }
    {
        return Err(fail(
            "listener main requires net.serve, web.serve, web.serveAsset web.serveAssetMany or web.serveSite",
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
    let connection_budget = if many || site {
        let ast::ExprKind::Int(count) = args[if site { 1 } else { 2 }].kind else {
            return Err(fail("connection count must be a static integer literal"));
        };
        if !(1..=16).contains(&count) {
            return Err(fail("connection count must be 1..16"));
        }
        Some(count as u8)
    } else {
        None
    };
    let mut site_assets = Vec::new();
    let (payload, asset_name) = if site {
        let mut names = Vec::new();
        // Validate all arguments before invoking any external asset loader.
        for (arg, ext) in args[2..].iter().zip([".html", ".css", ".js"]) {
            let ast::ExprKind::String(name) = &arg.kind else {
                return Err(fail("site asset names must be static String literals"));
            };
            if !crate::valid_asset_extension(name, ext) {
                return Err(fail("site assets require literal 1..64-byte sibling HTML, CSS and JS basenames in that order"));
            }
            names.push(name.clone());
        }
        for (i, (name, mime)) in names
            .into_iter()
            .zip([
                "text/html; charset=utf-8",
                "text/css; charset=utf-8",
                "text/javascript; charset=utf-8",
            ])
            .enumerate()
        {
            let contents = loader(&name).map_err(|msg| Diagnostic::new("ASSET-001", msg, 0..0))?;
            if contents.is_empty() || contents.len() > crate::MAX_ASSET_BYTES {
                return Err(fail("each site asset must contain 1..16384 UTF-8 bytes"));
            }
            let route = if i == 0 {
                "/".into()
            } else {
                format!("/{name}")
            };
            site_assets.push(ir::SiteAsset {
                name,
                route,
                mime,
                payload: contents,
            });
        }
        (String::new(), None)
    } else {
        let ast::ExprKind::String(payload) = &args[1].kind else {
            return Err(fail("listener payload must be a static String literal"));
        };
        if asset {
            if !crate::valid_asset_name(payload) {
                return Err(fail(
                "asset requires a literal HTML basename: 1..64 ASCII bytes, [A-Za-z0-9_-]+.html",
            ));
            }
            let name = payload.clone();
            let bytes = loader(&name).map_err(|msg| Diagnostic::new("ASSET-001", msg, 0..0))?;
            if bytes.is_empty() || bytes.len() > crate::MAX_ASSET_BYTES {
                return Err(fail(
                    "embedded HTML asset must contain 1..16384 UTF-8 bytes",
                ));
            }
            (bytes, Some(name))
        } else {
            if payload.is_empty() || payload.len() > 1024 {
                return Err(fail("listener payload must contain 1..1024 UTF-8 bytes"));
            }
            (payload.clone(), None)
        }
    };
    Ok(ir::Program {
        error_types: vec![],
        stdout: false,
        heap_pages: None,
        listener: Some(ir::Listener {
            port: approved,
            payload,
            http: p.web,
            asset_name,
            connection_budget,
            site_assets,
        }),
        functions: vec![ir::Function {
            name: "main".into(),
            args: vec![],
            result: Type::Unit,
            throws: vec![],
            requires: None,
            locals: 0,
            scratch: 0,
            arena_slots: vec![],
            heap_slots: vec![],
            body: vec![],
        }],
        main: 0,
        proofs: vec![],
    })
}
