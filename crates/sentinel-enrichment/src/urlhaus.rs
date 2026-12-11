use crate::{
    EnrichmentError, EnrichmentProvider, EnrichmentRequest, EnrichmentResult, ProviderConfig,
    Reputation,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use sentinel_ioc::IndicatorType;
use serde_json::Value;
use std::io::Read;
use std::sync::Arc;

const PROVIDER_NAME: &str = "urlhaus";
const DEFAULT_BASE_URL: &str = "https://urlhaus-api.abuse.ch/v1";

/// Maximum decoded response body accepted from URLHaus (10 MiB).
///
/// The limit is applied after transport decompression (for example gzip) so a
/// small compressed payload cannot expand into an unbounded decoded body.
pub const MAX_URLHAUS_RESPONSE_BYTES: u64 = 10 * 1024 * 1024;
const SUPPORTED_TYPES: &[IndicatorType] = &[
    IndicatorType::Url,
    IndicatorType::Domain,
    IndicatorType::Ipv4,
    IndicatorType::Md5,
    IndicatorType::Sha256,
];

pub trait UrlHausHttpClient: Send + Sync {
    fn post_form(
        &self,
        url: &str,
        auth_key: &str,
        form: &[(&str, &str)],
    ) -> Result<Value, EnrichmentError>;
}

#[derive(Debug, Clone)]
pub struct UreqUrlHausHttpClient {
    agent: ureq::Agent,
}

impl Default for UreqUrlHausHttpClient {
    fn default() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_secs(120))
                .redirects(0)
                .build(),
        }
    }
}

impl UreqUrlHausHttpClient {
    pub fn with_agent(agent: ureq::Agent) -> Self {
        Self { agent }
    }
}

impl UrlHausHttpClient for UreqUrlHausHttpClient {
    fn post_form(
        &self,
        url: &str,
        auth_key: &str,
        form: &[(&str, &str)],
    ) -> Result<Value, EnrichmentError> {
        let response = self
            .agent
            .post(url)
            .set("Auth-Key", auth_key)
            .send_form(form)
            .map_err(|err| EnrichmentError::Provider(format!("URLHaus request failed: {err}")))?;
        if (300..400).contains(&response.status()) {
            return Err(EnrichmentError::Provider(format!(
                "URLHaus redirect ({}) rejected",
                response.status()
            )));
        }

        let mut limited = response.into_reader().take(MAX_URLHAUS_RESPONSE_BYTES + 1);
        let mut body = Vec::new();
        limited.read_to_end(&mut body).map_err(|err| {
            EnrichmentError::Provider(format!("reading URLHaus response failed: {err}"))
        })?;
        if body.len() as u64 > MAX_URLHAUS_RESPONSE_BYTES {
            return Err(EnrichmentError::Provider(format!(
                "URLHaus response exceeded {MAX_URLHAUS_RESPONSE_BYTES} byte decoded body limit"
            )));
        }

        serde_json::from_slice(&body).map_err(|err| {
            EnrichmentError::Provider(format!("URLHaus response was not JSON: {err}"))
        })
    }
}

#[derive(Clone)]
pub struct UrlHausProvider {
    client: Arc<dyn UrlHausHttpClient>,
    base_url: String,
}

impl Default for UrlHausProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl UrlHausProvider {
    pub fn new() -> Self {
        Self {
            client: Arc::new(UreqUrlHausHttpClient::default()),
            base_url: DEFAULT_BASE_URL.to_string(),
        }
    }

    pub fn with_client(client: Arc<dyn UrlHausHttpClient>) -> Self {
        Self {
            client,
            base_url: DEFAULT_BASE_URL.to_string(),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    fn auth_key(config: &ProviderConfig) -> Result<String, EnrichmentError> {
        if let Some(value) = config.values.get("auth_key").and_then(Value::as_str) {
            if !value.trim().is_empty() {
                return Ok(value.trim().to_string());
            }
        }

        if let Some(secret_ref) = config.secret_ref.as_deref() {
            if let Some(env_name) = secret_ref.strip_prefix("env:") {
                let value = std::env::var(env_name).map_err(|_| {
                    EnrichmentError::Provider(format!(
                        "URLHaus Auth-Key environment variable {env_name} is not set"
                    ))
                })?;
                if !value.trim().is_empty() {
                    return Ok(value);
                }
                return Err(EnrichmentError::Provider(format!(
                    "URLHaus Auth-Key environment variable {env_name} is empty"
                )));
            }

            if !secret_ref.trim().is_empty() {
                return Ok(secret_ref.trim().to_string());
            }
        }

        Err(EnrichmentError::Provider(
            "URLHaus Auth-Key is required; set provider secret_ref to env:URLHAUS_AUTH_KEY or provide config value auth_key".into(),
        ))
    }

    fn request_parts(
        indicator_type: IndicatorType,
        value: &str,
    ) -> Option<(&'static str, Vec<(&'static str, String)>)> {
        match indicator_type {
            IndicatorType::Url => Some(("url", vec![("url", value.to_string())])),
            IndicatorType::Domain | IndicatorType::Ipv4 => {
                Some(("host", vec![("host", value.to_string())]))
            }
            IndicatorType::Md5 => Some(("payload", vec![("md5_hash", value.to_string())])),
            IndicatorType::Sha256 => Some(("payload", vec![("sha256_hash", value.to_string())])),
            _ => None,
        }
    }

    fn result_from_response(
        &self,
        request: &EnrichmentRequest,
        response: Value,
    ) -> EnrichmentResult {
        let status = response
            .get("query_status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();

        if status == "no_results" {
            return EnrichmentResult {
                provider_name: PROVIDER_NAME.to_string(),
                indicator_type: request.indicator_type,
                normalized_value: request.normalized_value.clone(),
                reputation: Reputation::Unknown,
                score: Some(0),
                verdict: Some("Not Listed".into()),
                summary: Some("Indicator is not listed in URLHaus.".into()),
                raw_json: response,
                expires_at: Some(Utc::now() + Duration::hours(24)),
            };
        }

        if status != "ok" {
            return EnrichmentResult {
                provider_name: PROVIDER_NAME.to_string(),
                indicator_type: request.indicator_type,
                normalized_value: request.normalized_value.clone(),
                reputation: Reputation::Unknown,
                score: None,
                verdict: Some(format!("URLHaus query status: {status}")),
                summary: Some("URLHaus did not return a definitive result.".into()),
                raw_json: response,
                expires_at: Some(Utc::now() + Duration::hours(6)),
            };
        }

        let online = response
            .get("url_status")
            .and_then(Value::as_str)
            .map(|status| status == "online")
            .unwrap_or_else(|| response_has_online_url(&response));
        let signature = response.get("signature").and_then(Value::as_str);
        let tags = response
            .get("tags")
            .and_then(Value::as_array)
            .map(|tags| {
                tags.iter()
                    .filter_map(Value::as_str)
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|tags| !tags.is_empty());
        let url_count = response
            .get("url_count")
            .and_then(|value| {
                value
                    .as_str()
                    .map(ToOwned::to_owned)
                    .or_else(|| value.as_i64().map(|value| value.to_string()))
            })
            .or_else(|| {
                response
                    .get("urls")
                    .and_then(Value::as_array)
                    .map(|urls| urls.len().to_string())
            });

        let mut parts = Vec::new();
        if online {
            parts.push("active malware URL observed".to_string());
        } else {
            parts.push("malware distribution indicator observed".to_string());
        }
        if let Some(signature) = signature {
            parts.push(format!("signature: {signature}"));
        }
        if let Some(tags) = tags {
            parts.push(format!("tags: {tags}"));
        }
        if let Some(url_count) = url_count {
            parts.push(format!("associated URLs: {url_count}"));
        }

        EnrichmentResult {
            provider_name: PROVIDER_NAME.to_string(),
            indicator_type: request.indicator_type,
            normalized_value: request.normalized_value.clone(),
            reputation: Reputation::KnownMalware,
            score: Some(if online { 90 } else { 75 }),
            verdict: Some("URLHaus Match".into()),
            summary: Some(parts.join("; ")),
            raw_json: response,
            expires_at: Some(Utc::now() + Duration::hours(12)),
        }
    }
}

#[async_trait]
impl EnrichmentProvider for UrlHausProvider {
    fn name(&self) -> &str {
        PROVIDER_NAME
    }

    fn supported_types(&self) -> &[IndicatorType] {
        SUPPORTED_TYPES
    }

    async fn enrich(
        &self,
        request: &EnrichmentRequest,
        config: &ProviderConfig,
    ) -> Result<EnrichmentResult, EnrichmentError> {
        if !config.enabled {
            return Err(EnrichmentError::Disabled {
                provider: PROVIDER_NAME.to_string(),
            });
        }

        let Some((endpoint, form)) =
            Self::request_parts(request.indicator_type, &request.normalized_value)
        else {
            return Err(EnrichmentError::UnsupportedIndicatorType {
                provider: PROVIDER_NAME.to_string(),
                indicator_type: request.indicator_type,
            });
        };

        let auth_key = Self::auth_key(config)?;
        let url = format!("{}/{}/", self.base_url, endpoint);
        let form_refs = form
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect::<Vec<_>>();
        let response = self.client.post_form(&url, &auth_key, &form_refs)?;

        Ok(self.result_from_response(request, response))
    }
}

fn response_has_online_url(response: &Value) -> bool {
    response
        .get("urls")
        .and_then(Value::as_array)
        .map(|urls| {
            urls.iter().any(|url| {
                url.get("url_status")
                    .and_then(Value::as_str)
                    .map(|status| status == "online")
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    type RecordedCall = (String, String, Vec<(String, String)>);

    #[derive(Default)]
    struct RecordingClient {
        calls: Mutex<Vec<RecordedCall>>,
        response: Value,
    }

    impl RecordingClient {
        fn new(response: Value) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                response,
            }
        }
    }

    impl UrlHausHttpClient for RecordingClient {
        fn post_form(
            &self,
            url: &str,
            auth_key: &str,
            form: &[(&str, &str)],
        ) -> Result<Value, EnrichmentError> {
            self.calls.lock().unwrap().push((
                url.to_string(),
                auth_key.to_string(),
                form.iter()
                    .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                    .collect(),
            ));
            Ok(self.response.clone())
        }
    }

    fn request(indicator_type: IndicatorType, value: &str) -> EnrichmentRequest {
        EnrichmentRequest {
            indicator_id: 1,
            indicator_type,
            normalized_value: value.into(),
            provider_name: "urlhaus".into(),
        }
    }

    #[tokio::test]
    async fn urlhaus_queries_url_with_auth_key() {
        let client = Arc::new(RecordingClient::new(json!({
            "query_status": "ok",
            "url_status": "online",
            "signature": "Heodo",
            "tags": ["exe", "loader"]
        })));
        let provider =
            UrlHausProvider::with_client(client.clone()).with_base_url("https://unit.test/v1");
        let mut config = ProviderConfig {
            enabled: true,
            ..Default::default()
        };
        config.values.insert("auth_key".into(), json!("test-key"));

        let result = provider
            .enrich(
                &request(IndicatorType::Url, "http://bad.example/a"),
                &config,
            )
            .await
            .expect("URLHaus response maps");

        assert_eq!(result.reputation, Reputation::KnownMalware);
        assert_eq!(result.score, Some(90));
        assert_eq!(result.verdict.as_deref(), Some("URLHaus Match"));
        assert!(result.summary.unwrap().contains("Heodo"));

        let calls = client.calls.lock().unwrap();
        assert_eq!(calls[0].0, "https://unit.test/v1/url/");
        assert_eq!(calls[0].1, "test-key");
        assert_eq!(
            calls[0].2,
            vec![("url".into(), "http://bad.example/a".into())]
        );
    }

    #[tokio::test]
    async fn urlhaus_maps_no_results_to_unknown() {
        let client = Arc::new(RecordingClient::new(json!({
            "query_status": "no_results"
        })));
        let provider = UrlHausProvider::with_client(client);
        let mut config = ProviderConfig {
            enabled: true,
            ..Default::default()
        };
        config.values.insert("auth_key".into(), json!("test-key"));

        let result = provider
            .enrich(&request(IndicatorType::Domain, "example.com"), &config)
            .await
            .expect("no results maps");

        assert_eq!(result.reputation, Reputation::Unknown);
        assert_eq!(result.score, Some(0));
        assert_eq!(result.verdict.as_deref(), Some("Not Listed"));
    }

    #[tokio::test]
    async fn urlhaus_uses_payload_hash_form() {
        let client = Arc::new(RecordingClient::new(json!({
            "query_status": "ok",
            "signature": "Lumma",
            "url_count": "3"
        })));
        let provider = UrlHausProvider::with_client(client.clone());
        let mut config = ProviderConfig {
            enabled: true,
            ..Default::default()
        };
        config.values.insert("auth_key".into(), json!("test-key"));

        provider
            .enrich(
                &request(
                    IndicatorType::Sha256,
                    "35e304d10d53834e3e41035d12122773c9a4d183a24e03f980ad3e6b2ecde7fa",
                ),
                &config,
            )
            .await
            .expect("hash maps");

        let calls = client.calls.lock().unwrap();
        assert_eq!(calls[0].0, "https://urlhaus-api.abuse.ch/v1/payload/");
        assert_eq!(
            calls[0].2[0],
            (
                "sha256_hash".into(),
                "35e304d10d53834e3e41035d12122773c9a4d183a24e03f980ad3e6b2ecde7fa".into()
            )
        );
    }

    #[tokio::test]
    async fn urlhaus_requires_auth_key() {
        let provider = UrlHausProvider::with_client(Arc::new(RecordingClient::new(json!({}))));
        let config = ProviderConfig {
            enabled: true,
            ..Default::default()
        };

        let err = provider
            .enrich(
                &request(IndicatorType::Url, "http://bad.example/a"),
                &config,
            )
            .await
            .expect_err("missing auth key fails");

        assert!(err.to_string().contains("Auth-Key"));
    }

    #[tokio::test]
    async fn urlhaus_disabled_provider_never_calls_http_client() {
        let client = Arc::new(RecordingClient::new(json!({"query_status": "ok"})));
        let provider = UrlHausProvider::with_client(client.clone());
        let mut config = ProviderConfig {
            enabled: false,
            ..Default::default()
        };
        config.values.insert("auth_key".into(), json!("test-key"));

        let err = provider
            .enrich(
                &request(IndicatorType::Url, "http://bad.example/a"),
                &config,
            )
            .await
            .expect_err("disabled provider fails");

        assert!(matches!(err, EnrichmentError::Disabled { .. }), "{err:?}");
        assert!(client.calls.lock().unwrap().is_empty());
    }

    fn gzip(payload: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(payload).unwrap();
        encoder.finish().unwrap()
    }

    fn spawn_gzip_server(body: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
        });
        (format!("http://{address}/v1/url/"), handle)
    }

    fn spawn_redirect_server(location: &'static str) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        });
        (format!("http://{address}/v1/url/"), handle)
    }

    #[test]
    fn ureq_client_rejects_response_that_decodes_past_limit() {
        let mut payload = String::with_capacity(11 * 1024 * 1024 + 64);
        payload.push_str("{\"query_status\":\"ok\",\"padding\":\"");
        payload.push_str(&" ".repeat(11 * 1024 * 1024));
        payload.push_str("\"}");
        assert!(payload.len() as u64 > MAX_URLHAUS_RESPONSE_BYTES);

        let compressed = gzip(payload.as_bytes());
        assert!(
            (compressed.len() as u64) < MAX_URLHAUS_RESPONSE_BYTES,
            "wire size must stay small to prove the decoded limit is enforced"
        );

        let (url, server) = spawn_gzip_server(compressed);
        let client = UreqUrlHausHttpClient::default();

        let err = client
            .post_form(&url, "test-key", &[("url", "http://bad.example/a")])
            .expect_err("oversized decoded response is rejected");

        server.join().unwrap();
        match err {
            EnrichmentError::Provider(message) => {
                assert!(
                    message.contains("decoded body limit"),
                    "expected decoded body limit error, got {message}"
                );
            }
            other => panic!("expected provider error, got {other:?}"),
        }
    }

    #[test]
    fn ureq_client_accepts_small_gzip_json_response() {
        let payload = br#"{"query_status":"ok","url_status":"online"}"#;
        let (url, server) = spawn_gzip_server(gzip(payload));
        let client = UreqUrlHausHttpClient::default();

        let value = client
            .post_form(&url, "test-key", &[("url", "http://bad.example/a")])
            .expect("small gzip response parses");

        server.join().unwrap();
        assert_eq!(
            value.get("query_status").and_then(Value::as_str),
            Some("ok")
        );
    }

    #[test]
    fn ureq_client_rejects_redirect_instead_of_following_it() {
        let (url, server) = spawn_redirect_server("http://127.0.0.1:9/redirect-target");
        let client = UreqUrlHausHttpClient::default();

        let err = client
            .post_form(&url, "test-key", &[("url", "http://bad.example/a")])
            .expect_err("302 response is rejected");

        server.join().unwrap();
        match err {
            EnrichmentError::Provider(message) => {
                assert!(message.to_lowercase().contains("redirect"), "{message}");
            }
            other => panic!("expected provider error, got {other:?}"),
        }
    }
}
