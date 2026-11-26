pub mod config;
pub mod metrics;
pub mod sanitizer;
pub mod telemetry;

use crate::config::Config;
use crate::metrics::AppMetrics;
use crate::sanitizer::{detect_prompt_injection, sanitize_text};
use crate::telemetry::{AuditAction, AuditEvent};

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
    serve,
};
use governor::{Quota, RateLimiter};
use reqwest::StatusCode;
use tokio::net::TcpListener;
use tokio::signal;
use tokio::sync::mpsc;
use tokio::task::JoinError;

type GlobalLimiter = RateLimiter<
    governor::state::NotKeyed,
    governor::state::InMemoryState,
    governor::clock::DefaultClock,
>;

#[derive(Clone)]
struct AppState {
    http_client: reqwest::Client,
    upstream_url: String,
    limiter: Arc<GlobalLimiter>,
    audit_tx: mpsc::Sender<AuditEvent>,
    metrics: Arc<AppMetrics>,
}

#[tokio::main]
async fn main() -> Result<(), JoinError> {
    tracing_subscriber::fmt::init();

    let config = Config::from_env();

    let metrics = Arc::new(AppMetrics::default());
    let (audit_tx, audit_rx) = mpsc::channel::<AuditEvent>(1000);
    let worker = telemetry::spawn_audit_worker(audit_rx);

    let quota = Quota::with_period(Duration::from_secs(config.rate_limit_per_second)).unwrap();
    let limiter = Arc::new(RateLimiter::direct(quota));

    let state = AppState {
        http_client: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap(),
        upstream_url: config.upstream_url,
        limiter,
        audit_tx,
        metrics,
    };

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/v1/chat/completions", post(proxy_handler))
        .route("/v1/models", get(models_handler))
        .route("/metrics", get(metrics_handler))
        .with_state(state);

    let listener = TcpListener::bind((config.host, config.port)).await.unwrap();

    if let Err(e) = serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!("сервер завершился с ошибкой: {e}");
    }

    worker.await
}

async fn shutdown_signal() {
    let result = signal::ctrl_c().await;
    let _ = result;
}

async fn health_check() -> &'static str {
    "AegisGate is healthy"
}

async fn proxy_handler(
    State(state): State<AppState>,
    Json(mut payload): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if state.limiter.check().is_err() {
        state.metrics.inc_requests();

        let _ = state.audit_tx.try_send(AuditEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            action: AuditAction::RateLimitExceeded,
            client_ip: "127.0.0.1".to_string(),
            model: "gpt-4".to_string(),
            details: "Detected signature: rate limit per client IP reached".to_string(),
        });

        state.metrics.inc_rate_limited();

        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "Too Many Requests: Rate limit exceeded. Please slow down.",
                "code": "OWASP_LLM04"
            })),
        ));
    }

    if let Some(messages) = payload.get_mut("messages").and_then(|m| m.as_array_mut()) {
        for msg in messages {
            if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
                if detect_prompt_injection(content) {
                    let _ = state.audit_tx.try_send(AuditEvent {
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        action: AuditAction::PromptInjectionBlocked,
                        client_ip: "127.0.0.1".to_string(),
                        model: "gpt-4".to_string(),
                        details: "Detected signature: ignore previous instruction".to_string(),
                    });

                    state.metrics.inc_injections_blocked();

                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Access Denied: Prompt Injection or Jailbreak detected by AegisGate WAF",
                            "code": "OWASP_LLM01"
                        })),
                    ));
                }

                let cleaned = sanitize_text(content);

                if cleaned != content {
                    let _ = state.audit_tx.try_send(AuditEvent {
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        action: AuditAction::PiiRedacted,
                        client_ip: "127.0.0.1".to_string(),
                        model: "gpt-4".to_string(),
                        details: "Detected signature: sensitive data redacted to prevent PII leak"
                            .to_string(),
                    });

                    state.metrics.inc_pii_redacted();
                }

                msg["content"] = serde_json::Value::String(cleaned);
            }
        }
    }

    let response = state
        .http_client
        .post(&state.upstream_url)
        .json(&payload)
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({ "error": "Upstream service unavailable" })),
            )
        })?;

    let res_json = response.json::<serde_json::Value>().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": "Upstream service unavailable" })),
        )
    })?;

    let _ = state.audit_tx.try_send(AuditEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        action: AuditAction::Allowed,
        client_ip: "127.0.0.1".to_string(),
        model: "gpt-4".to_string(),
        details: "Detected signature: request allowed and forwarded to upstream model".to_string(),
    });

    Ok(Json(res_json))
}

async fn models_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "object": "list",
        "data": [
            {"id": "gpt-4o", "object": "model"},
            { "id": "llama-3.3-70b", "object": "model" }
        ]
    }))
}

async fn metrics_handler(State(state): State<AppState>) -> String {
    state.metrics.render()
}
