use crate::config::TlsTrustStore;
use crate::types::{Feed, FeedResult, FetchedFeedItem};
use anyhow::{Context, Result};
use rss::Channel;

pub struct RssFetcher;

impl crate::feed::FeedFetcher for RssFetcher {
    fn fetch(&self, feed: &Feed, tls_trust_store: TlsTrustStore) -> Result<FeedResult> {
        let response = crate::http::agent(tls_trust_store)?
            .get(&feed.url)
            .call()
            .context("RSS feed request failed")?;
        let response = crate::http::reject_redirect(response, "RSS feed request")?;
        let body = response.into_string().context("reading RSS body")?;

        let channel = Channel::read_from(body.as_bytes()).context("parsing RSS feed")?;

        let mut items = Vec::new();
        for item in channel.items() {
            items.push(FetchedFeedItem {
                title: item.title().map(String::from),
                description: item.description().map(String::from),
                url: item.link().map(String::from),
                date: item.pub_date().and_then(|s| {
                    chrono::DateTime::parse_from_rfc2822(s)
                        .ok()
                        .map(|dt| dt.with_timezone(&chrono::Utc))
                }),
                source: Some(channel.title().to_string()),
                ..Default::default()
            });
        }

        let hash = crate::feed::utils::hash_content(&body);
        Ok(FeedResult {
            content_hash: hash,
            items,
            raw_content: body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::FeedFetcher;
    use crate::http::test_support::{
        response, spawn_one_shot_server, test_feed, UntouchedListener,
    };
    use crate::types::FeedType;

    #[test]
    fn fetch_refuses_redirect_without_contacting_destination() {
        let guarded = UntouchedListener::bind();
        let location = guarded.url("/steal");
        let (addr, server) = spawn_one_shot_server(response(
            "302 Found",
            &[("Location", location.as_str())],
            "",
        ));

        let feed = test_feed(FeedType::Rss, &format!("http://{addr}/feed.xml"));
        let error = RssFetcher
            .fetch(&feed, TlsTrustStore::Bundled)
            .expect_err("redirect should be refused");

        assert!(
            format!("{error:#}").contains("rejected by redirect policy"),
            "unexpected error: {error:#}"
        );
        guarded.assert_no_connection();
        server.join().expect("redirect server thread");
    }
}
