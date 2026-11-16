use serde::Serialize;
use tokio::sync::mpsc;

#[derive(Debug, Serialize, Clone)]
pub enum AuditAction {
    Allowed,
    PiiRedacted,
    PromptInjectionBlocked,
    RateLimitExceeded,
}

#[derive(Debug, Serialize, Clone)]
pub struct AuditEvent {
    pub timestamp: String,
    pub action: AuditAction,
    pub client_ip: String,
    pub model: String,
    pub details: String,
}

pub fn spawn_audit_worker(mut rx: mpsc::Receiver<AuditEvent>) {
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let json_event = serde_json::to_string(&event).unwrap();
            tracing::warn!(target: "security_audit", "[AUDIT_EVENT] {}", json_event);
        }
    });
}
