/// Embedded static web UI assets shared by `cero-proxy` and `cero-daemon`.
/// Returns `(content_type, bytes, immutable_cache)`.
pub fn lookup(path: &str) -> Option<(&'static str, &'static [u8], bool)> {
    match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", include_bytes!("assets/index.html"), false)),
        "/assets/app.css" => Some(("text/css; charset=utf-8", include_bytes!("assets/app.css"), false)),
        "/assets/app.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/app.js"), false)),
        "/assets/ui/core.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/core.js"), false)),
        "/assets/ui/charts.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/charts.js"), false)),
        "/assets/ui/console.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/console.js"), false)),
        "/assets/ui/tree.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/tree.js"), false)),
        "/assets/ui/views_dc.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_dc.js"), false)),
        "/assets/ui/views_node.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_node.js"), false)),
        "/assets/ui/views_vm.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_vm.js"), false)),
        "/assets/ui/views_ct.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_ct.js"), false)),
        "/assets/ui/views_storage.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/views_storage.js"), false)),
        "/assets/ui/row_editor.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/row_editor.js"), false)),
        "/assets/ui/wizards.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/wizards.js"), false)),
        "/assets/ui/events_dc.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/events_dc.js"), false)),
        "/assets/ui/events_node.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/events_node.js"), false)),
        "/assets/ui/events_guest.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/events_guest.js"), false)),
        "/assets/ui/components.js" => Some(("application/javascript; charset=utf-8", include_bytes!("assets/ui/components.js"), false)),
        "/assets/baloo2.woff2" => Some(("font/woff2", include_bytes!("assets/baloo2.woff2"), true)),
        "/assets/nunito.woff2" => Some(("font/woff2", include_bytes!("assets/nunito.woff2"), true)),
        "/assets/logo.png" => Some(("image/png", include_bytes!("assets/logo.png"), true)),
        "/assets/logo.svg" => Some(("image/svg+xml", include_bytes!("assets/logo.svg"), true)),
        "/assets/mascot.svg" => Some(("image/svg+xml", include_bytes!("assets/mascot.svg"), true)),
        "/assets/favicon.ico" => Some(("image/x-icon", include_bytes!("assets/favicon.ico"), true)),
        "/assets/open-sans-latin.woff2" => Some(("font/woff2", include_bytes!("assets/open-sans-latin.woff2"), true)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::lookup;

    #[test]
    fn embedded_web_assets_resolve() {
        let js_paths = [
            "/assets/app.js",
            "/assets/ui/core.js",
            "/assets/ui/charts.js",
            "/assets/ui/console.js",
            "/assets/ui/tree.js",
            "/assets/ui/views_dc.js",
            "/assets/ui/views_node.js",
            "/assets/ui/views_vm.js",
            "/assets/ui/views_ct.js",
            "/assets/ui/views_storage.js",
            "/assets/ui/row_editor.js",
            "/assets/ui/wizards.js",
            "/assets/ui/events_dc.js",
            "/assets/ui/events_node.js",
            "/assets/ui/events_guest.js",
            "/assets/ui/components.js",
        ];
        for p in js_paths {
            let (ct, body, imm) = lookup(p).expect("missing js asset");
            assert_eq!(ct, "application/javascript; charset=utf-8");
            assert!(!body.is_empty());
            assert!(!imm);
        }
        assert!(!lookup("/").unwrap().1.is_empty());
        assert!(!lookup("/assets/app.css").unwrap().1.is_empty());
        assert!(lookup("/assets/logo.png").unwrap().2);
        assert_eq!(lookup("/assets/logo.svg").unwrap().0, "image/svg+xml");
        assert!(lookup("/assets/open-sans-latin.woff2").unwrap().2);
        assert!(lookup("/assets/nonexistent.js").is_none());
        let og = super::og_png();
        assert_eq!(&og[1..4], b"PNG");
        assert_eq!(u32::from_be_bytes(og[16..20].try_into().unwrap()), 2400);
        assert_eq!(u32::from_be_bytes(og[20..24].try_into().unwrap()), 1260);
    }
}

/// OG image rendered in Rust from an SVG template (mascot + wordmark +
/// tagline) at 2x HD (2400x1260), rendered once and cached for the
/// process lifetime so the home server never re-renders per request.
pub fn og_png() -> &'static [u8] {
    static CACHE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    CACHE.get_or_init(render_og_png).as_slice()
}

fn render_og_png() -> Vec<u8> {
    let svg = og_svg("Timely Cloud", "Your Personal Cloud Hypervisor Panel");
    let mut opt = resvg::usvg::Options::default();
    opt.fontdb_mut().load_font_data(include_bytes!("assets/og-font.ttf").to_vec());
    let tree = resvg::usvg::Tree::from_str(&svg, &opt).expect("og svg template parses");
    let mut pixmap = resvg::tiny_skia::Pixmap::new(2400, 1260).expect("og pixmap");
    pixmap.fill(resvg::tiny_skia::Color::from_rgba8(0xef, 0xef, 0xef, 0xff));
    resvg::render(&tree, resvg::tiny_skia::Transform::from_scale(2.0, 2.0), &mut pixmap.as_mut());
    pixmap.encode_png().expect("og png encodes")
}

fn og_svg(title: &str, _tagline: &str) -> String {
    let mascot = include_str!("assets/mascot.svg");
    let inner = mascot
        .split_once('>').map(|(_, rest)| rest).unwrap_or("")
        .rsplit_once("</svg>").map(|(body, _)| body).unwrap_or("");
    format!(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630">
  <rect width="1200" height="630" fill="#efefef"/>
  <rect x="86" y="96" width="1040" height="450" rx="36" fill="#111111"/>
  <rect x="70" y="80" width="1040" height="450" rx="36" fill="#ffffff" stroke="#111111" stroke-width="6"/>
  <g transform="translate(105,150) scale(0.62)">{inner}</g>
  <text x="446" y="291" font-family="DejaVu Sans" font-size="84" font-weight="700" fill="#111111" opacity="0.18">{title}</text>
  <text x="440" y="285" font-family="DejaVu Sans" font-size="84" font-weight="700" fill="#111111">{title}</text>
  <text x="444" y="368" font-family="DejaVu Sans" font-size="33" font-weight="700" fill="#111111">Your Personal Cloud Hypervisor Panel</text>
  <rect x="444" y="405" width="180" height="14" rx="7" fill="#111111"/>
  <g class="og-accent" fill="none" stroke="#111111" stroke-width="6" stroke-linecap="round">
    <path d="M930 470a34 34 0 0 1 32-34 42 42 0 0 1 78 10 30 30 0 0 1-6 59H948a26 26 0 0 1-18-35z" fill="#ffffff"/>
    <path d="M1045 180v36M1027 198h36M1032 185l26 26M1058 185l-26 26"/>
    <path d="M150 110v24M138 122h24"/>
  </g>
</svg>"##)
}

/// Like `lookup`, but also serves dynamically rendered assets.
pub fn lookup_owned(path: &str) -> Option<(&'static str, std::borrow::Cow<'static, [u8]>, bool)> {
    if path == "/assets/og.png" {
        return Some(("image/png", std::borrow::Cow::Borrowed(og_png()), true));
    }
    lookup(path).map(|(ct, body, imm)| (ct, std::borrow::Cow::Borrowed(body), imm))
}
