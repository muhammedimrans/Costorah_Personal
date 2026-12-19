//! The web app: one static page and its script, served by the cloud itself (no build step, no third-party code).
//! The same page is the phone app: it can be added to the home screen.

use axum::http::header;
use axum::response::IntoResponse;

pub const INDEX: &str = include_str!("web/index.html");
pub const APP_JS: &str = include_str!("web/app.js");
pub const APP_CSS: &str = include_str!("web/app.css");
pub const SW_JS: &str = include_str!("web/sw.js");
pub const MANIFEST: &str = include_str!("web/manifest.webmanifest");
pub const ICON: &str = include_str!("web/icon.svg");
/// Outfit (SIL Open Font License 1.1, see web/OUTFIT-OFL.txt), the typeface of the Costorah consoles. Served from
/// here so the page keeps its `default-src 'self'` policy.
pub const FONT: &[u8] = include_bytes!("web/outfit.woff2");

pub async fn index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX)
}
pub async fn app_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], APP_JS)
}
pub async fn app_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}
pub async fn sw_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SW_JS)
}
pub async fn manifest() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/manifest+json")], MANIFEST)
}
pub async fn icon() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], ICON)
}
pub async fn font() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "font/woff2")], FONT)
}
