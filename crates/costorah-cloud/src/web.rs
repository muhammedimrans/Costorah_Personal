//! The web app: one static page and its script, served by the cloud itself (no build step, no third-party code).
//! The same page is the phone app: it can be added to the home screen.

use axum::http::header;
use axum::response::IntoResponse;

pub const INDEX: &str = include_str!("web/index.html");
pub const APP_JS: &str = include_str!("web/app.js");
/// Reads what a laptop encrypted for this browser.
pub const SEALED_JS: &str = include_str!("web/sealed.js");
pub const APP_CSS: &str = include_str!("web/app.css");
pub const SW_JS: &str = include_str!("web/sw.js");
pub const MANIFEST: &str = include_str!("web/manifest.webmanifest");
pub const ICON: &str = include_str!("web/icon.svg");
/// Outfit (SIL Open Font License 1.1, see web/OUTFIT-OFL.txt), the typeface of the Costorah consoles. Served from
/// here so the page keeps its `default-src 'self'` policy.
/// Home screen and notification icons: iPhones ignore SVG icons and draw a letter instead, so these are PNGs.
pub const APPLE_TOUCH_ICON: &[u8] = include_bytes!("web/apple-touch-icon.png");
pub const ICON_192: &[u8] = include_bytes!("web/icon-192.png");
pub const ICON_512: &[u8] = include_bytes!("web/icon-512.png");
pub const ICON_MASKABLE_512: &[u8] = include_bytes!("web/icon-maskable-512.png");
/// Android draws a notification's badge from its alpha only: a white mark on transparent.
pub const BADGE_96: &[u8] = include_bytes!("web/badge-96.png");
pub const FONT: &[u8] = include_bytes!("web/outfit.woff2");

pub async fn index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX)
}
pub async fn app_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], APP_JS)
}
pub async fn sealed_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], SEALED_JS)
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
fn png(bytes: &'static [u8]) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], bytes)
}
pub async fn apple_touch_icon() -> impl IntoResponse {
    png(APPLE_TOUCH_ICON)
}
pub async fn icon_192() -> impl IntoResponse {
    png(ICON_192)
}
pub async fn icon_512() -> impl IntoResponse {
    png(ICON_512)
}
pub async fn icon_maskable_512() -> impl IntoResponse {
    png(ICON_MASKABLE_512)
}
pub async fn badge_96() -> impl IntoResponse {
    png(BADGE_96)
}
