use crate::config::TlsTrustStore;
use crate::types::{Feed, FeedResult, FetchedFeedItem};
use anyhow::{Context, Result};
use scraper::{Html, Selector};

pub struct WebFetcher;

impl crate::feed::FeedFetcher for WebFetcher {
    fn fetch(&self, feed: &Feed, tls_trust_store: TlsTrustStore) -> Result<FeedResult> {
        let response = crate::http::agent(tls_trust_store)?
            .get(&feed.url)
            .call()
            .context("Website fetch failed")?;
        let response = crate::http::reject_redirect(response, "Website fetch")?;
        let body = response.into_string().context("reading website body")?;

        let document = Html::parse_document(&body);
        let selector = Selector::parse("body").unwrap();
        let text = document
            .select(&selector)
            .next()
            .map(|el| el.text().collect::<Vec<_>>().join(" "))
            .unwrap_or_default();

        let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let hash = crate::feed::utils::hash_content(&cleaned);

        let items = vec![FetchedFeedItem {
            title: Some(format!("Content from {}", feed.name)),
            description: Some(cleaned.chars().take(500).collect()),
            ..Default::default()
        }];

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

        let feed = test_feed(FeedType::Website, &format!("http://{addr}/page"));
        let error = WebFetcher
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
