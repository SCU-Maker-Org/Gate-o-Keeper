use serde::{Deserialize, Serialize};
use std::env;
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub http_addr: String,
    pub internal_http_addr: String,
    pub database_url: String,
    pub redis_url: String,
    pub jwt_secret: String,
    pub authentik_issuer: String,
    pub authentik_api_base_url: String,
    pub authentik_api_token: String,
    pub authentik_webhook_secret: String,
    pub authentik_client_id: String,
    pub authentik_client_secret: String,
    pub authentik_discovery_url: Option<String>,
    pub authentik_admin_groups: Vec<String>,
    pub backchannel_logout_allowed_ips: Vec<IpAddr>,
    pub trusted_proxies: Vec<IpAddr>,
    pub mqtt_host: String,
    /// Broker endpoint advertised to adapters (must be reachable by devices).
    pub mqtt_public_endpoint: Option<String>,
    pub mqtt_port: u16,
    pub mqtt_client_id: String,
    pub mqtt_username: String,
    pub mqtt_password: String,
    pub mqtt_ca_cert: PathBuf,
    pub mqtt_client_cert: PathBuf,
    pub mqtt_client_key: PathBuf,
    pub mqtt_broker_api_url: String,
    pub mqtt_broker_api_key: String,
    pub mqtt_broker_api_secret: String,
    pub internal_mqtt_secret: String,
    pub static_dir: Option<PathBuf>,
}

fn derive_origin_url(raw_url: &str, fallback: &str) -> String {
    if let Ok(parsed) = reqwest::Url::parse(raw_url) {
        let scheme = parsed.scheme();
        if let Some(host) = parsed.host_str() {
            let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
            return format!("{scheme}://{host}{port_part}");
        }
    }
    fallback.to_string()
}

impl AppConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let _ = dotenvy::dotenv();

        let read_non_empty = |key: &str| -> Option<String> {
            env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let parse_csv = |key: &str| -> Vec<String> {
            env::var(key)
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        };

        let parse_ips = |key: &str| -> anyhow::Result<Vec<IpAddr>> {
            let mut ips = Vec::new();
            for item in parse_csv(key) {
                let ip: IpAddr = item
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid IP in {key} ('{item}'): {e}"))?;
                ips.push(ip);
            }
            Ok(ips)
        };

        let read_secret_or_warn = |key: &str, min_len: usize, dev_fallback: &str| -> String {
            match read_non_empty(key) {
                Some(trimmed) => {
                    if trimmed.len() < min_len {
                        tracing::warn!(
                            key,
                            min_len,
                            "secret is shorter than recommended minimum length"
                        );
                    }
                    trimmed
                }
                None => {
                    tracing::warn!(
                        key,
                        "secret environment variable is not set; using insecure development default"
                    );
                    dev_fallback.to_string()
                }
            }
        };

        let discovery = read_non_empty("AUTHENTIK_DISCOVERY_URL");

        let authentik_issuer = read_non_empty("AUTHENTIK_ISSUER")
            .unwrap_or_else(|| "https://id.example.com/application/o/locker/".into());

        let validate_oidc_scheme = |key: &str, url: &str| -> anyhow::Result<()> {
            if url.starts_with("https://") {
                return Ok(());
            }
            if url.starts_with("http://") {
                tracing::warn!(
                    key,
                    url,
                    "{key} uses insecure http://; use https:// in production"
                );
                return Ok(());
            }
            anyhow::bail!("{key} must start with https:// or http://");
        };

        validate_oidc_scheme("AUTHENTIK_ISSUER", &authentik_issuer)?;
        if let Some(ref d) = discovery {
            validate_oidc_scheme("AUTHENTIK_DISCOVERY_URL", d)?;
        }

        let authentik_api_base_url = read_non_empty("AUTHENTIK_API_BASE_URL")
            .map(|s| s.trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let source = discovery.as_deref().unwrap_or(&authentik_issuer);
                derive_origin_url(source, "http://authentik-server:9000")
            });

        let authentik_api_token = match read_non_empty("AUTHENTIK_API_TOKEN")
            .or_else(|| read_non_empty("AUTHENTIK_BOOTSTRAP_TOKEN"))
        {
            Some(token) => token,
            None => {
                tracing::warn!(
                    "AUTHENTIK_API_TOKEN (or AUTHENTIK_BOOTSTRAP_TOKEN) is not set; using insecure development default"
                );
                "dev-authentik-api-token".to_string()
            }
        };

        let internal_mqtt_secret =
            read_secret_or_warn("INTERNAL_MQTT_SECRET", 16, "dev-internal-mqtt-secret");

        let authentik_webhook_secret = read_non_empty("AUTHENTIK_WEBHOOK_SECRET")
            .unwrap_or_else(|| internal_mqtt_secret.clone());

        let authentik_client_id = read_non_empty("AUTHENTIK_CLIENT_ID")
            .or_else(|| read_non_empty("VITE_AUTHENTIK_CLIENT_ID"))
            .unwrap_or_else(|| "locker-client-id".into());

        let static_dir = read_non_empty("STATIC_DIR").map(PathBuf::from);

        let admin_groups = {
            let g = parse_csv("AUTHENTIK_ADMIN_GROUPS");
            if g.is_empty() {
                vec!["locker-admins".to_string()]
            } else {
                g
            }
        };

        Ok(Self {
            http_addr: read_non_empty("HTTP_ADDR").unwrap_or_else(|| "0.0.0.0:8080".into()),
            internal_http_addr: read_non_empty("INTERNAL_HTTP_ADDR")
                .unwrap_or_else(|| "0.0.0.0:8081".into()),
            database_url: read_non_empty("DATABASE_URL")
                .unwrap_or_else(|| "sqlite:///data/locker.db?mode=rwc".into()),
            redis_url: read_non_empty("REDIS_URL")
                .unwrap_or_else(|| "redis://127.0.0.1:6379".into()),
            jwt_secret: read_secret_or_warn(
                "JWT_SECRET",
                32,
                "dev-only-jwt-secret-change-me-in-production-64-bytes",
            ),
            authentik_issuer,
            authentik_api_base_url,
            authentik_api_token,
            authentik_webhook_secret,
            authentik_client_id,
            authentik_client_secret: read_secret_or_warn(
                "AUTHENTIK_CLIENT_SECRET",
                12,
                "locker-client-secret",
            ),
            authentik_discovery_url: discovery,
            authentik_admin_groups: admin_groups,
            backchannel_logout_allowed_ips: parse_ips("BACKCHANNEL_LOGOUT_ALLOWED_IPS")?,
            trusted_proxies: parse_ips("TRUSTED_PROXIES")?,
            mqtt_host: read_non_empty("MQTT_HOST").unwrap_or_else(|| "broker".into()),
            mqtt_public_endpoint: read_non_empty("MQTT_PUBLIC_ENDPOINT"),
            mqtt_port: read_non_empty("MQTT_PORT")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8883),
            mqtt_client_id: read_non_empty("MQTT_CLIENT_ID")
                .unwrap_or_else(|| "locker-backend".into()),
            mqtt_username: read_non_empty("MQTT_USERNAME")
                .unwrap_or_else(|| "locker-backend".into()),
            mqtt_password: read_secret_or_warn("MQTT_PASSWORD", 16, "backend-internal-mqtt-secret"),
            mqtt_ca_cert: PathBuf::from(
                read_non_empty("MQTT_CA_CERT").unwrap_or_else(|| "/certs/ca.crt".into()),
            ),
            mqtt_client_cert: PathBuf::from(
                read_non_empty("MQTT_CLIENT_CERT").unwrap_or_else(|| "/certs/backend.crt".into()),
            ),
            mqtt_client_key: PathBuf::from(
                read_non_empty("MQTT_CLIENT_KEY").unwrap_or_else(|| "/certs/backend.key".into()),
            ),
            mqtt_broker_api_url: read_non_empty("MQTT_BROKER_API_URL")
                .unwrap_or_else(|| "http://broker:18083/api/v5".into()),
            mqtt_broker_api_key: read_secret_or_warn(
                "MQTT_BROKER_API_KEY",
                16,
                "locker-emqx-api-key",
            ),
            mqtt_broker_api_secret: read_secret_or_warn(
                "MQTT_BROKER_API_SECRET",
                16,
                "locker-emqx-api-secret",
            ),
            internal_mqtt_secret,
            static_dir,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitRule {
    pub max: i64,
    pub window_sec: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RateLimitConfig {
    pub unlock_user: RateLimitRule,
    pub unlock_ip: RateLimitRule,
    pub sso_exchange_ip: RateLimitRule,
    pub auth_refresh_ip: RateLimitRule,
    pub auth_backchannel_logout_ip: RateLimitRule,
    pub adapter_register_id: RateLimitRule,
    pub adapter_register_ip: RateLimitRule,
    pub adapter_status_id: RateLimitRule,
    pub adapter_status_ip: RateLimitRule,
    pub mqtt_conn_client: RateLimitRule,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            unlock_user: RateLimitRule {
                max: 5,
                window_sec: 60,
            },
            unlock_ip: RateLimitRule {
                max: 20,
                window_sec: 60,
            },
            sso_exchange_ip: RateLimitRule {
                max: 10,
                window_sec: 60,
            },
            auth_refresh_ip: RateLimitRule {
                max: 30,
                window_sec: 60,
            },
            auth_backchannel_logout_ip: RateLimitRule {
                max: 60,
                window_sec: 60,
            },
            adapter_register_id: RateLimitRule {
                max: 3,
                window_sec: 3600,
            },
            adapter_register_ip: RateLimitRule {
                max: 10,
                window_sec: 60,
            },
            adapter_status_id: RateLimitRule {
                max: 12,
                window_sec: 60,
            },
            adapter_status_ip: RateLimitRule {
                max: 30,
                window_sec: 60,
            },
            mqtt_conn_client: RateLimitRule {
                max: 10,
                window_sec: 60,
            },
        }
    }
}

fn default_refresh_token_ttl_days() -> i64 {
    7
}

fn default_access_token_ttl_min() -> i64 {
    15
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemConfig {
    pub unlock_replay_window_sec: i64,
    pub command_timeout_ms: u64,
    pub max_devices_per_user: i64,
    #[serde(default = "default_access_token_ttl_min")]
    pub access_token_ttl_min: i64,
    #[serde(default = "default_refresh_token_ttl_days")]
    pub refresh_token_ttl_days: i64,
    pub audit_retention_days: i64,
    pub offline_unknown_sec: i64,
    pub state_report_period_sec: i64,
    pub admin_groups: Vec<String>,
    #[serde(default)]
    pub rate_limits: RateLimitConfig,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            unlock_replay_window_sec: 60,
            command_timeout_ms: 10_000,
            max_devices_per_user: 3,
            access_token_ttl_min: default_access_token_ttl_min(),
            refresh_token_ttl_days: default_refresh_token_ttl_days(),
            audit_retention_days: 90,
            offline_unknown_sec: 300,
            state_report_period_sec: 60,
            admin_groups: vec!["locker-admins".to_string()],
            rate_limits: RateLimitConfig::default(),
        }
    }
}
