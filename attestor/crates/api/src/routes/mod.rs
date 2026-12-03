//! Route registration.

use crate::state::AppState;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use tower_http::trace::TraceLayer;

mod agent_seal_pubkey;
mod attestor_tls;
mod avatar;
mod clone;
mod config;
pub(crate) mod credentials;
mod deploy;
mod deployment;
mod deployments;
mod lifecycle_auth;
mod merge;
mod operator;
mod preflight;
mod probe;
mod providers;
mod provision;
pub(crate) mod releases;
mod reset;
mod retry;
mod settings;
mod start;
mod status;
mod stop;
mod ws;

// Static assets — embedded into the binary at compile time so deployment
// is one-file-and-go (mirrors `0g-sandbox/web/static.go`'s `//go:embed`).
const INDEX_HTML: &[u8] = include_bytes!("../../web/index.html");
const ETHERS_JS: &[u8] = include_bytes!("../../web/ethers.umd.min.js");
// Vendored fonts (latin subsets, variable) — replaces the Google Fonts CDN
// link so first paint doesn't depend on an external host (blocked/slow in
// CN deployments) and the console stays zero-third-party.
const FONTS_CSS: &[u8] = include_bytes!("../../web/fonts/fonts.css");
const FONT_BRICOLAGE: &[u8] = include_bytes!("../../web/fonts/bricolage-grotesque-var.woff2");
const FONT_FRAUNCES: &[u8] = include_bytes!("../../web/fonts/fraunces-var.woff2");
const FONT_FRAUNCES_I: &[u8] = include_bytes!("../../web/fonts/fraunces-italic-var.woff2");
const FONT_GEIST_MONO: &[u8] = include_bytes!("../../web/fonts/geist-mono-var.woff2");

pub fn router(state: AppState) -> Router {
    // Headless mode (ATTESTOR_CONSOLE_ENABLED=false): the web console's HTML +
    // /static assets are not served. But "/" MUST still return 200 — load
    // balancers commonly health-check "/", and a 404 there makes them mark the
    // backend unhealthy and pull it from rotation, 502-ing the *whole* domain
    // including the API (observed on the SLB in front of agenticid.0g.ai). So
    // headless serves a bare "ok" at "/"; the full HTTP API below is always
    // routed and reachable direct-to-host regardless.
    let mut r = Router::new();
    if state.cfg.console_enabled {
        r = r
            .route("/", get(serve_index))
            .route("/static/ethers.js", get(serve_ethers))
            .route(
                "/static/fonts.css",
                get(|| static_asset("text/css; charset=utf-8", FONTS_CSS)),
            )
            .route(
                "/static/fonts/bricolage-grotesque-var.woff2",
                get(|| static_asset("font/woff2", FONT_BRICOLAGE)),
            )
            .route(
                "/static/fonts/fraunces-var.woff2",
                get(|| static_asset("font/woff2", FONT_FRAUNCES)),
            )
            .route(
                "/static/fonts/fraunces-italic-var.woff2",
                get(|| static_asset("font/woff2", FONT_FRAUNCES_I)),
            )
            .route(
                "/static/fonts/geist-mono-var.woff2",
                get(|| static_asset("font/woff2", FONT_GEIST_MONO)),
            );
    } else {
        r = r.route("/", get(|| async { "ok" }));
    }
    r.route("/avatar/default.svg", get(avatar::default_avatar))
        .route("/avatar/:seed", get(avatar::keyed_avatar))
        .route("/health", get(health))
        .route("/config", get(config::handle))
        .route("/releases", get(releases::handle))
        .route("/inference/providers", get(providers::read))
        .route(
            "/admin/inference/providers",
            axum::routing::put(providers::update),
        )
        .route("/deploy", post(deploy::handle))
        .route("/operator", get(operator::handle_get).put(operator::handle_set))
        .route("/clone", post(clone::handle))
        .route(
            "/provision",
            get(provision::challenge).post(provision::handle),
        )
        .route("/attestor-tls", get(attestor_tls::handle))
        .route("/probe", post(probe::handle))
        .route("/status", post(status::handle))
        .route("/merge/keys", post(merge::handle_keys))
        // GET and POST alike are owner-gated: the settings document is the
        // owner's, so it is not in any public tier and this is the only way
        // to read it.
        .route(
            "/settings",
            get(settings::handle_get).post(settings::handle),
        )
        .route("/settings/seed", post(settings::handle_seed))
        // Owner credential sets for sealed's credential proxy: owner-signed
        // reads and writes, container writebacks signed by agentSeal, and
        // the owner's cross-agent pending counts.
        .route(
            "/credentials",
            get(credentials::handle_get).post(credentials::handle_post),
        )
        .route(
            "/credentials/writeback",
            post(credentials::handle_writeback),
        )
        .route("/credentials/pending", get(credentials::handle_pending))
        .route(
            "/credentials/notify",
            get(credentials::handle_notify_get).post(credentials::handle_notify_post),
        )
        .route("/start", post(start::handle))
        .route("/stop", post(stop::handle))
        .route("/retry", post(retry::handle))
        .route("/reset", post(reset::handle))
        .route("/deployment/:seal_id", get(deployment::handle))
        .route("/deployments", get(deployments::handle))
        .route("/agent-seal-pubkey", get(agent_seal_pubkey::handle))
        .route("/ws/subscribe", get(ws::handle))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

async fn serve_index() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
}

async fn serve_ethers() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        ETHERS_JS,
    )
}

/// Immutable embedded asset with a long-lived cache header (contents only
/// change with a binary rebuild, so aggressive caching is safe).
async fn static_asset(content_type: &'static str, body: &'static [u8]) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        body,
    )
}
