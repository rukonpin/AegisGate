use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub upstream_url: String,
    pub rate_limit_per_second: u64,
}

impl Config {
    pub fn from_env() -> Self {
        let host = env::var("GATEWAY_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());

        let port = env::var("GATEWAY_PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(8080);

        let upstream_url =
            env::var("UPSTREAM_URL").unwrap_or_else(|_| "https://httpbin.org/post".to_string());

        let rate_limit_per_second = env::var("RATE_LIMIT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(2);

        Config {
            host,
            port,
            upstream_url,
            rate_limit_per_second,
        }
    }
}
