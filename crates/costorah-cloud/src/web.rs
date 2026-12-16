//! The web app: one static page and its script, served by the cloud itself (no build step, no third-party code).
//! The same page is the phone app: it can be added to the home screen.

use axum::http::header;
use axum::response::IntoResponse;

pub const INDEX: &str = include_str!("web/index.html");
pub const APP_JS: &str = include_str!("web/app.js");
pub const APP_CSS: &str = include_str!("web/app.css");

pub async fn index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX)
}
pub async fn app_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], APP_JS)
}
pub async fn app_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}
