//! Route registration.

use crate::state::AppState;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;

mod agent_seal_pubkey;
mod attestor_tls;
mod avatar;
mod clone;
mod commit;
mod config;
pub(crate) mod credentials;
pub(crate) mod delegations;
#[cfg(test)]
mod delegations_wire;
mod deploy;
mod deployment;
mod deployments;
mod files;
mod first_data;
mod lifecycle_auth;
mod merge;
mod offers;
mod operator;
mod preflight;
mod probe;
mod providers;
mod provision;
pub(crate) mod releases;
mod reset;
mod retry;
mod sandbox_account;
mod sandbox_grant;
mod settings;
mod start;
mod status;
mod stop;
mod storage;
#[cfg(test)]
mod storage_tests;
mod ways;
#[cfg(test)]
mod ways_tests;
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

fn cors_layer(state: &AppState) -> tower_http::cors::CorsLayer {
    use tower_http::cors::AllowOrigin;
    let origins: Vec<axum::http::HeaderValue> = state
        .cfg
        .console_origins
        .iter()
        .filter_map(|o| o.parse().ok())
        .collect();
    if origins.is_empty() {
        return tower_http::cors::CorsLayer::new();
    }
    tower_http::cors::CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderName::from_static("x-auth-message"),
            axum::http::HeaderName::from_static("x-auth-signature"),
            axum::http::HeaderName::from_static("x-delegation-record"),
            axum::http::HeaderName::from_static("x-delegation-signature"),
            axum::http::HeaderName::from_static("x-agentic-client"),
        ])
}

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
        .nest("/delegations", delegations::routes())
        .route(
            "/sandbox-grant",
            get(sandbox_grant::lookup)
                .post(sandbox_grant::grant)
                .delete(sandbox_grant::revoke),
        )
        .route("/sandbox-account", post(sandbox_account::handle))
        .route("/config", get(config::handle))
        .route("/sandbox-offer", get(offers::handle))
        .route("/releases", get(releases::handle))
        .route("/inference/providers", get(providers::read))
        .route(
            "/admin/inference/providers",
            axum::routing::put(providers::update),
        )
        .route("/deploy", post(deploy::handle))
        .route(
            "/operator",
            get(operator::handle_get).put(operator::handle_set),
        )
        .route("/clone", post(clone::handle))
        .route(
            "/provision",
            get(provision::challenge).post(provision::handle),
        )
        .route("/attestor-tls", get(attestor_tls::handle))
        .route("/probe", post(probe::handle))
        .route("/status", post(status::handle))
        .route("/merge/keys", post(merge::handle_keys))
        .route(
            "/agent/commit",
            post(commit::handle).layer(axum::extract::DefaultBodyLimit::max(commit::MOST_BYTES)),
        )
        .route("/agent/files", post(files::handle))
        // GET and POST alike are owner-gated: the settings document is the
        // owner's, so it is not in any public tier and this is the only way
        // to read it.
        .route(
            "/settings",
            get(settings::handle_get).post(settings::handle),
        )
        .route("/settings/seed", post(settings::handle_seed))
        // The owner's storage: the card that pays for an agent's storage,
        // read, opened and taken with the owner-signature headers of
        // /settings.
        .route(
            "/storage/account",
            get(storage::handle_get).post(storage::handle_open),
        )
        .route("/storage/account/accept", post(storage::handle_accept))
        .route("/storage/notices", post(storage::handle_notices))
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
        .route(
            "/deployments",
            get(deployments::handle).layer(CompressionLayer::new()),
        )
        .route("/first-data/:root", get(first_data::handle))
        .route("/agent-seal-pubkey", get(agent_seal_pubkey::handle))
        .route("/ws/subscribe", get(ws::handle))
        .layer(cors_layer(&state))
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

#[cfg(test)]
mod cors_tests {
    use super::*;
    use crate::state::AppState;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::util::ServiceExt;

    fn state_with_origins(origins: Vec<&str>) -> AppState {
        let mut state = crate::state::state_for_tests();
        state.cfg.console_origins = origins.iter().map(|o| o.to_string()).collect();
        state
    }

    #[tokio::test]
    async fn an_allowed_origin_gets_cors_headers() {
        let app = router(state_with_origins(vec!["https://console.example"]));
        let response = app
            .oneshot(
                Request::get("/config")
                    .header("Origin", "https://console.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("Access-Control-Allow-Origin"),
            Some(&"https://console.example".parse().unwrap())
        );
        assert!(response
            .headers()
            .get("Access-Control-Allow-Credentials")
            .is_none());
    }

    #[tokio::test]
    async fn an_unlisted_origin_gets_no_cors_headers() {
        let app = router(state_with_origins(vec!["https://console.example"]));
        let response = app
            .oneshot(
                Request::get("/config")
                    .header("Origin", "https://attacker.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response
            .headers()
            .get("Access-Control-Allow-Origin")
            .is_none());
    }

    #[tokio::test]
    async fn with_origins_unset_no_response_carries_cors_headers() {
        let app = router(state_with_origins(vec![]));
        let response = app
            .oneshot(
                Request::get("/config")
                    .header("Origin", "https://console.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response
            .headers()
            .get("Access-Control-Allow-Origin")
            .is_none());
    }

    #[tokio::test]
    async fn a_preflight_is_answered_for_an_allowed_origin() {
        let app = router(state_with_origins(vec!["https://console.example"]));
        let response = app
            .oneshot(
                Request::options("/settings")
                    .header("Origin", "https://console.example")
                    .header("Access-Control-Request-Method", "POST")
                    .header(
                        "Access-Control-Request-Headers",
                        "content-type,x-auth-message,x-auth-signature,x-delegation-record,x-delegation-signature",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get("Access-Control-Allow-Origin")
                .unwrap(),
            "https://console.example"
        );
        assert_eq!(
            response
                .headers()
                .get("Access-Control-Allow-Methods")
                .unwrap(),
            "GET,POST,PUT,DELETE"
        );
        assert!(response
            .headers()
            .get("Access-Control-Allow-Headers")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("x-auth-message"));
        assert!(response
            .headers()
            .get("Access-Control-Allow-Headers")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("x-delegation-record"));
        assert!(response
            .headers()
            .get("Access-Control-Allow-Credentials")
            .is_none());
    }

    #[tokio::test]
    async fn a_browser_may_revoke_the_sandbox_grant_and_send_the_client_header() {
        let app = router(state_with_origins(vec!["https://console.example"]));
        let response = app
            .oneshot(
                Request::options("/sandbox-grant")
                    .header("Origin", "https://console.example")
                    .header("Access-Control-Request-Method", "DELETE")
                    .header("Access-Control-Request-Headers", "content-type,x-agentic-client")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let methods = response
            .headers()
            .get("Access-Control-Allow-Methods")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(methods.split(',').any(|m| m == "DELETE"), "{methods}");
        let headers = response
            .headers()
            .get("Access-Control-Allow-Headers")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(headers.split(',').any(|h| h == "x-agentic-client"), "{headers}");
    }

    #[tokio::test]
    async fn a_preflight_from_an_unlisted_origin_is_refused() {
        let app = router(state_with_origins(vec!["https://console.example"]));
        let response = app
            .oneshot(
                Request::options("/settings")
                    .header("Origin", "https://attacker.example")
                    .header("Access-Control-Request-Method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            response
                .headers()
                .get("Access-Control-Allow-Origin")
                .is_none(),
            "an unlisted origin gets no CORS headers, whatever the status"
        );
    }

    #[tokio::test]
    async fn config_publishes_the_allowed_origins() {
        let state = state_with_origins(vec!["https://console.example"]);
        let app = router(state);
        let response = app
            .oneshot(
                Request::get("/config")
                    .header("Accept", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let cfg: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            cfg["console_origins"],
            serde_json::json!(["https://console.example"])
        );
    }
}

#[cfg(test)]
mod router_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::util::ServiceExt;

    #[tokio::test]
    async fn delegation_routes_are_served_under_delegations() {
        let app = router(crate::state::state_for_tests());
        let response = app
            .clone()
            .oneshot(
                Request::get(
                    "/delegations/revoked?owner=0x0000000000000000000000000000000000000001&since=0",
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let gone = app
            .clone()
            .oneshot(
                Request::post("/delegations/revoke-sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"owner":"0x0000000000000000000000000000000000000001"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            gone.status(),
            StatusCode::NOT_FOUND,
            "the 0.7.0 route that replaces revoke-sessions is revoke-all"
        );
        let one_kind = app
            .clone()
            .oneshot(
                Request::post("/delegations/revoke-all")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"owner":"0x0000000000000000000000000000000000000001","kind":"operator"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(one_kind.status(), StatusCode::UNAUTHORIZED);
    }
}
