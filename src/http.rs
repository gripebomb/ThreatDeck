use crate::config::TlsTrustStore;
use anyhow::{Context, Result};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

/// Default timeout applied to all HTTP agents built through this module.
///
/// Callers that need a tighter or looser budget (for example the article
/// reader) override it explicitly on the returned builder.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

pub fn agent(tls_trust_store: TlsTrustStore) -> Result<ureq::Agent> {
    Ok(agent_builder(tls_trust_store)?.build())
}

pub fn agent_builder(tls_trust_store: TlsTrustStore) -> Result<ureq::AgentBuilder> {
    agent_builder_with_timeout(tls_trust_store, DEFAULT_HTTP_TIMEOUT)
}

/// Builds an agent with an explicit overall timeout.
///
/// Redirects are never followed: `ureq` returns the raw 3xx response instead
/// so that callers can apply their own destination policy before any second
/// request (and any forwarding of credentials) takes place.
pub(crate) fn agent_builder_with_timeout(
    tls_trust_store: TlsTrustStore,
    timeout: Duration,
) -> Result<ureq::AgentBuilder> {
    let mut builder = ureq::AgentBuilder::new().timeout(timeout).redirects(0);
    if tls_trust_store == TlsTrustStore::Os {
        let connector = native_tls::TlsConnector::new().context("creating native TLS connector")?;
        builder = builder.tls_connector(Arc::new(connector));
    }
    Ok(builder)
}

/// Rejects redirect responses so that no request auto-follows an untrusted
/// `Location` (which could downgrade to cleartext or forward credentials).
pub fn reject_redirect(response: ureq::Response, context: &str) -> Result<ureq::Response> {
    let status = response.status();
    if (300..400).contains(&status) {
        anyhow::bail!("{context}: HTTP redirect ({status}) rejected by redirect policy");
    }
    Ok(response)
}

/// Reads at most `max_bytes` from `response`, appending `" [truncated]"`
/// when the body was longer. The read is hard-bounded (`take`) so a large or
/// stalled body never gets buffered in full.
pub(crate) fn read_body_limited(response: ureq::Response, max_bytes: usize) -> Result<String> {
    let limit = max_bytes.saturating_add(1);
    let mut buffer = Vec::new();
    response
        .into_reader()
        .take(limit as u64)
        .read_to_end(&mut buffer)
        .with_context(|| "reading HTTP response body")?;
    let truncated = buffer.len() > max_bytes;
    if truncated {
        buffer.truncate(max_bytes);
    }
    let mut body = String::from_utf8_lossy(&buffer).into_owned();
    if truncated {
        body.push_str(" [truncated]");
    }
    Ok(body)
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::types::{Feed, FeedType};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::thread;
    use std::time::Duration;

    /// A bound listener that is never accepted from, used to prove that a
    /// request never reached a destination.
    pub(crate) struct UntouchedListener {
        listener: TcpListener,
        pub(crate) addr: SocketAddr,
    }

    impl UntouchedListener {
        pub(crate) fn bind() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
            listener
                .set_nonblocking(true)
                .expect("make listener non-blocking");
            let addr = listener.local_addr().expect("read listener address");
            Self { listener, addr }
        }

        pub(crate) fn url(&self, path: &str) -> String {
            format!("http://{}{}", self.addr, path)
        }

        pub(crate) fn assert_no_connection(&self) {
            match self.listener.accept() {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Ok(_) => panic!(
                    "listener at {} unexpectedly received a connection",
                    self.addr
                ),
                Err(error) => panic!("unexpected accept error: {error}"),
            }
        }
    }

    /// Spawns a one-shot HTTP server that answers with `response` and closes.
    pub(crate) fn spawn_one_shot_server(response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        let addr = listener.local_addr().expect("read server address");
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                if read_request(BufReader::new(&mut stream)).is_ok() {
                    let _ = stream.write_all(&response);
                    let _ = stream.flush();
                }
            }
        });
        (addr, handle)
    }

    // Dropping a socket with unread POST data can reset the connection on macOS,
    // making the client lose the mock response even after a successful write.
    fn read_request(mut reader: impl BufRead) -> std::io::Result<()> {
        let mut length = 0;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value
                        .trim()
                        .parse::<u64>()
                        .expect("test request content length");
                }
            }
        }
        let bytes = std::io::copy(&mut reader.take(length), &mut std::io::sink())?;
        if bytes != length {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    #[test]
    fn mock_server_drains_a_request_body_split_across_reads() {
        let request = b"POST / HTTP/1.1\r\ncontent-length: 10\r\n\r\n0123456789";
        let mut reader = BufReader::with_capacity(4, &request[..]);
        read_request(&mut reader).unwrap();
        assert!(reader.fill_buf().unwrap().is_empty());
        assert!(read_request(&request[..request.len() - 1]).is_err());
    }

    /// Builds a raw HTTP/1.1 response with a fixed body and `Connection: close`.
    pub(crate) fn response(status_line: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
        let mut response = format!("HTTP/1.1 {status_line}\r\n");
        for (name, value) in headers {
            response.push_str(&format!("{name}: {value}\r\n"));
        }
        response.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        ));
        response.into_bytes()
    }

    pub(crate) fn test_feed(feed_type: FeedType, url: &str) -> Feed {
        Feed {
            id: 1,
            name: "Test Feed".to_string(),
            url: url.to_string(),
            feed_type,
            enabled: true,
            interval_secs: 300,
            last_fetch_at: None,
            last_error: None,
            last_fetch_success_at: None,
            last_fetch_failed_at: None,
            last_failure_phase: None,
            last_failure_kind: None,
            last_http_status: None,
            consecutive_failures: 0,
            content_hash: None,
            created_at: chrono::Utc::now(),
            api_template_id: None,
            api_key: None,
            custom_headers: None,
            tor_proxy: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TlsTrustStore;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn default_http_timeout_is_two_minutes() {
        assert_eq!(DEFAULT_HTTP_TIMEOUT, Duration::from_secs(120));
    }

    #[test]
    fn read_body_limited_truncates_large_bodies() {
        let (addr, server) = super::test_support::spawn_one_shot_server(
            super::test_support::response("200 OK", &[], &"x".repeat(10_000)),
        );
        let agent = agent(TlsTrustStore::Bundled).expect("build agent");
        let response = agent
            .get(&format!("http://{addr}/large"))
            .call()
            .expect("perform request");

        let body = read_body_limited(response, 32).expect("read bounded body");

        server.join().expect("one-shot server thread");
        assert_eq!(body, format!("{} [truncated]", "x".repeat(32)));
    }

    #[test]
    fn agent_builder_with_timeout_fails_fast_on_stalled_response() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stalling listener");
        let addr = listener.local_addr().expect("read listener address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept stalled client");
            // Drain the request, then withhold response headers until the
            // client gives up and closes the socket.
            let mut buffer = [0u8; 1024];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let agent = agent_builder_with_timeout(TlsTrustStore::Bundled, Duration::from_millis(200))
            .expect("build agent with short timeout")
            .build();
        let started = Instant::now();
        let result = agent.get(&format!("http://{addr}/stall")).call();
        let elapsed = started.elapsed();

        assert!(result.is_err(), "stalled response should fail the request");
        assert!(
            elapsed < Duration::from_secs(5),
            "request timeout took too long: {elapsed:?}"
        );
        server.join().expect("stalling server thread");
    }
}
