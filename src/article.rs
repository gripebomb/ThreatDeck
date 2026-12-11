use crate::config::TlsTrustStore;
use anyhow::{Context, Result};
use scraper::{Html, Selector};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

pub fn fetch_article_text(url: &str, tls_trust_store: TlsTrustStore) -> Result<String> {
    validate_article_url(url)?;

    let agent = crate::http::agent_builder(tls_trust_store)?
        .timeout(Duration::from_secs(20))
        .user_agent("ThreatDeck/0.7.0 article reader")
        .resolver(PublicOnlyResolver)
        .build();
    let response = agent
        .get(url)
        .call()
        .with_context(|| format!("fetching article URL: {}", url))?;
    let response = crate::http::reject_redirect(response, "article fetch")?;
    let body = response
        .into_string()
        .context("reading article response body")?;
    extract_readable_text(&body)
}

fn validate_article_url(raw: &str) -> Result<()> {
    let parsed = url::Url::parse(raw).context("invalid article URL")?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => anyhow::bail!(
            "unsupported article URL scheme '{other}': only http and https are allowed"
        ),
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        anyhow::bail!("article URL must include a host");
    }
    if parsed.port_or_known_default().is_none() {
        anyhow::bail!("article URL must include a port");
    }
    Ok(())
}

/// Resolver that refuses to return any non-public `SocketAddr`.
///
/// `ureq` resolves the host once and connects to the returned addresses, so
/// validating here rejects loopback, private, link-local, and other special
/// purpose ranges and also closes the DNS-rebinding gap between validation and
/// connection.
struct PublicOnlyResolver;

impl ureq::Resolver for PublicOnlyResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addresses: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no socket addresses resolved for {netloc}"),
            ));
        }
        if let Some(denied) = addresses.iter().find(|addr| !is_public_ip(addr.ip())) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing non-public address {} for article URL host {netloc}",
                    denied.ip()
                ),
            ));
        }
        Ok(addresses)
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_public_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_public_ipv6(ipv6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }

    let octets = ip.octets();
    // "This network": 0.0.0.0/8.
    if octets[0] == 0 {
        return false;
    }
    // Carrier-grade NAT / shared address space: 100.64.0.0/10.
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return false;
    }
    // IETF protocol assignments: 192.0.0.0/24.
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return false;
    }
    // 6to4 relay anycast: 192.88.99.0/24.
    if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
        return false;
    }
    // Benchmarking: 198.18.0.0/15.
    if octets[0] == 198 && (18..=19).contains(&octets[1]) {
        return false;
    }
    // Reserved: 240.0.0.0/4 (includes the limited broadcast address).
    if octets[0] >= 240 {
        return false;
    }

    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    // `to_ipv4` covers IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible
    // (`::a.b.c.d`) addresses, so an embedded loopback/private IPv4 address
    // cannot be used to bypass the address policy.
    if let Some(ipv4) = ip.to_ipv4() {
        return is_public_ipv4(ipv4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }

    let segments = ip.segments();
    // 6to4: 2002::/16 embeds an IPv4 address in the next two segments.
    if segments[0] == 0x2002 {
        return false;
    }
    // Teredo: 2001:0000::/32.
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        return false;
    }
    // NAT64 well-known prefix: 64:ff9b::/96.
    if segments[0] == 0x0064 && segments[1] == 0xff9b {
        return false;
    }
    // NAT64 local-use prefix: 64:ff9b:1::/48.
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        return false;
    }
    // Link-local: fe80::/10.
    if segments[0] & 0xffc0 == 0xfe80 {
        return false;
    }
    // Unique-local: fc00::/7.
    if segments[0] & 0xfe00 == 0xfc00 {
        return false;
    }
    // Documentation: 2001:db8::/32.
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return false;
    }

    true
}

pub fn extract_readable_text(html: &str) -> Result<String> {
    let document = Html::parse_document(html);
    for selector in ["article", "main", "body"] {
        let selector = Selector::parse(selector).expect("static selector is valid");
        if let Some(node) = document.select(&selector).next() {
            let text = collect_articleish_text(&node);
            if !text.is_empty() {
                return Ok(text);
            }
        }
    }
    anyhow::bail!("article did not contain readable text")
}

fn collect_articleish_text(node: &scraper::ElementRef<'_>) -> String {
    let text_selector = Selector::parse("h1, h2, h3, h4, p, li, blockquote, pre")
        .expect("static selector is valid");
    let parts: Vec<String> = node
        .select(&text_selector)
        .map(|child| normalize_whitespace(&child.text().collect::<Vec<_>>().join(" ")))
        .filter(|part| !part.is_empty())
        .collect();

    if !parts.is_empty() {
        return parts.join("\n\n");
    }

    normalize_whitespace(&node.text().collect::<Vec<_>>().join(" "))
}

fn normalize_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::test_support::UntouchedListener;

    #[test]
    fn extract_readable_text_prefers_article_body() {
        let html = r#"
            <html>
              <body>
                <nav>Navigation noise</nav>
                <article>
                  <h1>Important threat report</h1>
                  <p>First paragraph &amp; context.</p>
                  <p>Second paragraph with indicators.</p>
                </article>
              </body>
            </html>
        "#;

        let text = extract_readable_text(html).unwrap();

        assert!(text.contains("Important threat report"));
        assert!(text.contains("First paragraph & context."));
        assert!(text.contains("Second paragraph with indicators."));
        assert!(!text.contains("Navigation noise"));
    }

    #[test]
    fn fetch_refuses_loopback_before_connecting() {
        let listener = UntouchedListener::bind();
        let error = fetch_article_text(
            &format!("http://127.0.0.1:{}/internal", listener.addr.port()),
            TlsTrustStore::Bundled,
        )
        .expect_err("loopback article URL should be refused");

        assert!(
            format!("{error:#}").contains("non-public address"),
            "unexpected error: {error:#}"
        );
        listener.assert_no_connection();
    }

    #[test]
    fn fetch_rejects_non_http_schemes() {
        for url in ["file:///etc/passwd", "ftp://example.com/a"] {
            let error = fetch_article_text(url, TlsTrustStore::Bundled)
                .expect_err("non-http scheme should be refused");
            assert!(
                format!("{error:#}").contains("only http and https are allowed"),
                "unexpected error for {url}: {error:#}"
            );
        }
    }

    #[test]
    fn is_public_ip_rejects_non_routable_ipv4() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.5",
            "198.51.100.7",
            "203.0.113.9",
            "100.64.1.1",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "0.1.2.3",
            "192.0.0.1",
            "192.88.99.1",
        ] {
            let ip: IpAddr = ip.parse().expect("valid IP");
            assert!(!is_public_ip(ip), "expected {ip} to be rejected");
        }
    }

    #[test]
    fn is_public_ip_rejects_non_routable_ipv6() {
        for ip in [
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "::10.0.0.1",
            "2002:7f00:1::",
            "2001::1",
            "64:ff9b::7f00:1",
        ] {
            let ip: IpAddr = ip.parse().expect("valid IP");
            assert!(!is_public_ip(ip), "expected {ip} to be rejected");
        }
    }

    #[test]
    fn is_public_ip_accepts_routable_addresses() {
        for ip in ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"] {
            let ip: IpAddr = ip.parse().expect("valid IP");
            assert!(is_public_ip(ip), "expected {ip} to be accepted");
        }
    }
}
