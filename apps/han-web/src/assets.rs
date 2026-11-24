//! The page and its files, embedded in the binary. Nothing is fetched from anywhere else at run time.

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

const INDEX: &str = include_str!("../assets/index.html");
const APP_JS: &str = include_str!("../assets/app.js");
const LIB_JS: &str = include_str!("../assets/lib.mjs");
const APP_CSS: &str = include_str!("../assets/app.css");
const ICON: &str = include_str!("../assets/icon.svg");
const MANIFEST: &str = include_str!("../assets/manifest.webmanifest");

/// The content security policy: only this origin's files and its own WebSocket; no inline script, no frames.
fn csp(origin: &str) -> String {
    let ws = origin
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
         connect-src 'self' {ws}; manifest-src 'self'; base-uri 'none'; form-action 'none'; \
         frame-ancestors 'none'"
    )
}

fn respond(body: &'static str, content_type: &'static str, origin: &str) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    let h = r.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(v) = HeaderValue::from_str(&csp(origin)) {
        h.insert(HeaderName::from_static("content-security-policy"), v);
    }
    h.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    r
}

/// `GET /`.
pub(crate) fn page(origin: &str) -> Response {
    respond(INDEX, "text/html; charset=utf-8", origin)
}

/// `GET /<file>`: one of the embedded files, or 404.
pub(crate) fn file(name: &str, origin: &str) -> Response {
    let (body, content_type) = match name {
        "app.js" | "lib.mjs" => (
            if name == "app.js" { APP_JS } else { LIB_JS },
            "text/javascript; charset=utf-8",
        ),
        "app.css" => (APP_CSS, "text/css; charset=utf-8"),
        "icon.svg" => (ICON, "image/svg+xml"),
        "manifest.webmanifest" => (MANIFEST, "application/manifest+json"),
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };
    respond(body, content_type, origin)
}
