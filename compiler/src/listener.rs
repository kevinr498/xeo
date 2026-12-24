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
) -> Result<ir::Program> {
    let fail = |msg: &str| Diagnostic::new("SEC-006", msg, 0..0);
    let approved = manifest
        .and_then(Manifest::tcp_port_approved)
        .ok_or_else(|| {
            fail("import std.net or std.web requires an explicit network.inbound.tcp=[N] manifest grant")
        })?;
    let uint_approved = manifest.is_some_and(|m| m.uint_query_approved());
    let graph_approved = manifest.is_some_and(|m| m.uint_graph_approved());
    let json_approved = manifest.is_some_and(|m| m.uint_json_approved());
    let pair_approved = manifest.is_some_and(|m| m.uint_json_pair_approved());
    if p.stdout
        || (p.network && p.web)
        || !p.distinct.is_empty()
        || !p.structs.is_empty()
        || !p.enums.is_empty()
        || !p.generic_instances.is_empty()
        || if graph_approved {
            !(3..=9).contains(&p.functions.len())
        } else {
            p.functions.len() != if uint_approved { 2 } else { 1 }
        }
    {
        return Err(fail("loopback listener requires only one of import std.net or std.web and one unconditional main serving entry; no other declarations or console import"));
    }
    let f = p.functions.last().expect("checked listener function count");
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
    let text_query = p.web && name == "web.serveTextQuery";
    let graph_query = p.web && name == "web.serveUIntQueryGraph";
    let pair_query = p.web && name == "web.serveUIntJsonPair";
    let json_query = pair_query || (p.web && name == "web.serveUIntJson");
    let uint_query = graph_query || json_query || (p.web && name == "web.serveUIntQuery");
    if uint_query != uint_approved
        || graph_query != graph_approved
        || json_query != json_approved
        || pair_query != pair_approved
    {
        return Err(fail("web.serveUIntQuery requires its distinct exact [web.uint_query] capability and cannot use ordinary listener fallback"));
    }
    if text_query != manifest.is_some_and(|m| m.text_query_approved()) {
        return Err(fail("web.serveTextQuery requires its distinct exact [web.text_query] capability and cannot use ordinary listener fallback"));
    }
    let many = p.web && name == "web.serveAssetMany";
    let site = p.web && name == "web.serveSite";
    let asset = p.web && (name == "web.serveAsset" || many);
    if (name != expected && !asset && !site && !text_query && !uint_query)
        || args.len()
            != if site {
                5
            } else if pair_query {
                4
            } else if many || uint_query {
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
    let uint_query_handler = if uint_query {
        if pair_query {
            if !matches!(&args[1].kind,ast::ExprKind::String(s) if s=="left")
                || !matches!(&args[2].kind,ast::ExprKind::String(s) if s=="right")
            {
                return Err(fail(
                    "web.serveUIntJsonPair requires exact ordered literal fields left,right",
                ));
            }
        } else if !matches!(&args[1].kind,ast::ExprKind::String(s) if s=="value") {
            return Err(fail("web.serveUIntQuery field must be exact literal value"));
        }
        if !matches!(&args[if pair_query {3}else{2}].kind,ast::ExprKind::Name(n) if n==&p.functions[0].name)
        {
            return Err(fail(
                "web.serveUIntQuery requires exact sole preceding ordinary handler name",
            ));
        }
        Some(if graph_query {
            crate::http_uint::check_graph(p.functions[..p.functions.len() - 1].to_vec())?
        } else if pair_query {
            crate::http_uint::check_pair(p.functions[0].clone())?
        } else {
            crate::http_uint::check(p.functions[0].clone())?
        })
    } else {
        None
    };
    let (payload, asset_name) = if uint_query {
        (String::new(), None)
    } else if text_query {
        if !matches!(&args[1].kind,ast::ExprKind::String(s) if s=="value") {
            return Err(fail("web.serveTextQuery field must be exact literal value"));
        }
        (String::new(), None)
    } else if site {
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
        input_decimal: false,
        secret_equal: false,
        html_text: false,
        stdout: false,
        heap_pages: None,
        heap_transfer: false,
        heap_access: false,
        heap_vec: false,
        gc_pages: None,
        gc_layout: None,
        listener: Some(ir::Listener {
            port: approved,
            payload,
            http: p.web,
            text_query,
            uint_query_handler,
            uint_json: json_query,
            uint_json_pair: pair_query,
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
