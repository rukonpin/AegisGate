use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct AppMetrics {
    requests_total: AtomicU64,
    injections_blocked_total: AtomicU64,
    pii_redacted_total: AtomicU64,
    rate_limited_total: AtomicU64,
}

impl AppMetrics {
    pub fn inc_requests(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_injections_blocked(&self) {
        self.injections_blocked_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_pii_redacted(&self) {
        self.pii_redacted_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render(&self) -> String {
        format!(
            "# HELP aegisgate_requests_total Total number of incoming HTTP requests\n\
            # TYPE aegisgate_requests_total counter\n\
            aegisgate_requests_total {}\n\n\
            # HELP aegisgate_injections_blocked_total Blocked prompt injections\n\
            # TYPE aegisgate_injections_blocked_total counter\n\
            aegisgate_injections_blocked_total {}\n\n\
            # HELP aegisgate_pii_redacted_total Masked PII data leaks\n\
            # TYPE aegisgate_pii_redacted_total counter\n\
            aegisgate_pii_redacted_total {}\n\n\
            # HELP aegisgate_rate_limited_total Blocked rate limit requests\n\
            # TYPE aegisgate_rate_limited_total counter\n\
            aegisgate_rate_limited_total {}\n",
            self.requests_total.load(Ordering::Relaxed),
            self.injections_blocked_total.load(Ordering::Relaxed),
            self.pii_redacted_total.load(Ordering::Relaxed),
            self.rate_limited_total.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_metrics_print_zeros() {
        let app = AppMetrics::default();
        let test = "# HELP aegisgate_requests_total Total number of incoming HTTP requests\n\
            # TYPE aegisgate_requests_total counter\n\
            aegisgate_requests_total 0\n\n\
            # HELP aegisgate_injections_blocked_total Blocked prompt injections\n\
            # TYPE aegisgate_injections_blocked_total counter\n\
            aegisgate_injections_blocked_total 0\n\n\
            # HELP aegisgate_pii_redacted_total Masked PII data leaks\n\
            # TYPE aegisgate_pii_redacted_total counter\n\
            aegisgate_pii_redacted_total 0\n\n\
            # HELP aegisgate_rate_limited_total Blocked rate limit requests\n\
            # TYPE aegisgate_rate_limited_total counter\n\
            aegisgate_rate_limited_total 0\n";

        assert_eq!(app.render(), test);
    }

    #[test]
    fn filled_metrics_print_counts() {
        let app = AppMetrics::default();

        app.inc_requests();
        app.inc_injections_blocked();
        app.inc_injections_blocked();
        app.inc_pii_redacted();
        app.inc_pii_redacted();
        app.inc_pii_redacted();
        app.inc_rate_limited();
        app.inc_rate_limited();
        app.inc_rate_limited();
        app.inc_rate_limited();

        let test = "# HELP aegisgate_requests_total Total number of incoming HTTP requests\n\
            # TYPE aegisgate_requests_total counter\n\
            aegisgate_requests_total 1\n\n\
            # HELP aegisgate_injections_blocked_total Blocked prompt injections\n\
            # TYPE aegisgate_injections_blocked_total counter\n\
            aegisgate_injections_blocked_total 2\n\n\
            # HELP aegisgate_pii_redacted_total Masked PII data leaks\n\
            # TYPE aegisgate_pii_redacted_total counter\n\
            aegisgate_pii_redacted_total 3\n\n\
            # HELP aegisgate_rate_limited_total Blocked rate limit requests\n\
            # TYPE aegisgate_rate_limited_total counter\n\
            aegisgate_rate_limited_total 4\n";

        assert_eq!(app.render(), test);
    }
}
