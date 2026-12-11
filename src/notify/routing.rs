//! Side-effect-free notification routing, shared by alert and enrichment triggers.

use super::{AlertNotificationContext, NotificationEnrichment, NotificationIndicator};
use crate::types::{
    Alert, Feed, Keyword, NotificationConfig, NotificationRouting, RoutingMatchMode,
};

pub(crate) fn matches_routing(
    cfg: &NotificationConfig,
    alert: &Alert,
    feed: &Feed,
    keyword: &Keyword,
    context: &AlertNotificationContext,
    routing: &NotificationRouting,
) -> bool {
    if !cfg.enabled
        || alert.effective_severity() < cfg.min_criticality
        || (!routing.feed_ids.is_empty() && !routing.feed_ids.contains(&feed.id))
        || (!routing.keyword_ids.is_empty() && !routing.keyword_ids.contains(&keyword.id))
        || nonblank(&routing.exclude_tags).any(|tag| has_tag(&context.tags, tag))
    {
        return false;
    }

    let tags = match_tags(&context.tags, routing);
    if !routing.has_enrichment_predicates() {
        return tags.unwrap_or(true);
    }
    match (tags, routing.match_mode) {
        (Some(true), RoutingMatchMode::Any) => true,
        (Some(false), RoutingMatchMode::All) => false,
        _ => matches_enrichment(&context.indicators, routing),
    }
}

fn nonblank(values: &[String]) -> impl Iterator<Item = &str> {
    values.iter().map(|s| s.trim()).filter(|s| !s.is_empty())
}

fn has_tag(tags: &[String], required: &str) -> bool {
    tags.iter()
        .any(|tag| tag.trim().eq_ignore_ascii_case(required))
}

/// An absent group must not turn an Any rule into an unconditional match.
fn match_tags(tags: &[String], routing: &NotificationRouting) -> Option<bool> {
    if !routing.has_tag_predicates() {
        return None;
    }
    let mut any = nonblank(&routing.require_any_tags).peekable();
    let mut all = nonblank(&routing.require_all_tags).peekable();
    if any.peek().is_none() && all.peek().is_none() {
        return None;
    }
    Some(
        (any.peek().is_none() || any.any(|tag| has_tag(tags, tag)))
            && all.all(|tag| has_tag(tags, tag)),
    )
}

fn matches_enrichment(indicators: &[NotificationIndicator], routing: &NotificationRouting) -> bool {
    // Each predicate may be satisfied by a different indicator on the alert.
    let results = || {
        indicators
            .iter()
            .flat_map(|indicator| &indicator.enrichments)
    };
    if routing.require_cisa_kev && !results().any(is_cisa_kev) {
        return false;
    }
    if let Some(minimum) = routing.min_risk_score {
        if !indicators.iter().any(|i| i.risk_score >= Some(minimum))
            && !results().any(|result| result.score >= Some(minimum))
        {
            return false;
        }
    }
    if !routing.reputations.is_empty()
        && !results().any(|result| {
            labels(result).any(|label| {
                routing
                    .reputations
                    .iter()
                    .any(|wanted| normalized(label).eq(normalized(wanted)))
            })
        })
    {
        return false;
    }
    routing.indicator_types.is_empty()
        || indicators.iter().any(|indicator| {
            let matches = |name: &str| {
                routing
                    .indicator_types
                    .iter()
                    .any(|wanted| wanted.trim().eq_ignore_ascii_case(name))
            };
            matches(indicator.type_label()) || matches(&format!("{:?}", indicator.indicator_type))
        })
}

fn labels(result: &NotificationEnrichment) -> impl Iterator<Item = &str> {
    result
        .reputation
        .iter()
        .chain(&result.verdict)
        .map(String::as_str)
}

fn normalized(label: &str) -> impl Iterator<Item = char> + '_ {
    label
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .flat_map(char::to_lowercase)
}

fn is_cisa_kev(result: &NotificationEnrichment) -> bool {
    (result.provider_name.eq_ignore_ascii_case("cisa-kev")
        || result.provider_type.eq_ignore_ascii_case("cisa_kev"))
        && labels(result).any(|label| {
            label.eq_ignore_ascii_case("Known Exploited")
                || label.eq_ignore_ascii_case("KnownExploited")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::worker::{test_alert, test_feed, test_keyword};
    use crate::types::{Criticality, NotificationChannel};
    use sentinel_ioc::IndicatorType;

    fn matches(context: &AlertNotificationContext, route: &NotificationRouting) -> bool {
        let cfg = NotificationConfig {
            id: 1,
            name: "Test".into(),
            channel: NotificationChannel::Webhook,
            config_json: "{}".into(),
            enabled: true,
            min_criticality: Criticality::High,
            routing_json: None,
            created_at: chrono::Utc::now(),
        };
        let feed = Feed {
            id: 7,
            ..test_feed()
        };
        let keyword = Keyword {
            id: 9,
            ..test_keyword(Criticality::High)
        };
        matches_routing(
            &cfg,
            &test_alert(Criticality::High),
            &feed,
            &keyword,
            context,
            route,
        )
    }

    fn context() -> AlertNotificationContext {
        AlertNotificationContext {
            tags: vec![" News ".into(), "Ransomware Gang".into()],
            indicators: vec![NotificationIndicator {
                indicator_type: IndicatorType::Cve,
                value: "CVE-2025-12345".into(),
                reputation: "Known Exploited".into(),
                risk_score: Some(80),
                stored_risk_score: Some(95),
                enrichments: vec![NotificationEnrichment {
                    provider_name: "CISA-KEV".into(),
                    provider_type: "other".into(),
                    reputation: Some("Malicious".into()),
                    verdict: Some("Known Exploited".into()),
                    score: Some(90),
                }],
            }],
        }
    }

    #[test]
    fn tag_lists_combine_and_ignore_blank_entries() {
        let context = context();
        let mut route = NotificationRouting {
            require_all_tags: vec!["news".into(), " Ransomware Gang ".into(), " ".into()],
            require_any_tags: vec!["other".into(), "NEWS".into()],
            match_mode: RoutingMatchMode::Any,
            ..Default::default()
        };
        assert!(matches(&context, &route));
        route.require_any_tags.pop();
        assert!(!matches(&context, &route));
        route.require_any_tags = vec!["   ".into()];
        assert!(matches(&context, &route));
        route.require_all_tags.push("Missing".into());
        assert!(!matches(&context, &route));
        route.require_all_tags.clear();
        route.min_risk_score = Some(99);
        assert!(!matches(&context, &route));
    }

    #[test]
    fn hard_filters_override_both_matching_groups_in_either_mode() {
        let context = context();
        for match_mode in [RoutingMatchMode::All, RoutingMatchMode::Any] {
            let mut route = NotificationRouting {
                match_mode,
                require_any_tags: vec!["news".into()],
                require_cisa_kev: true,
                feed_ids: vec![3, 7],
                keyword_ids: vec![9, 10],
                ..Default::default()
            };
            assert!(matches(&context, &route));
            route.exclude_tags.push(" NEWS ".into());
            assert!(!matches(&context, &route));
            route.exclude_tags.clear();
            route.feed_ids = vec![9];
            assert!(!matches(&context, &route));
            route.feed_ids.clear();
            route.keyword_ids = vec![7];
            assert!(!matches(&context, &route));
        }
    }

    #[test]
    fn group_modes_do_not_relax_individual_enrichment_predicates() {
        let context = context();
        let mut route = NotificationRouting {
            require_all_tags: vec!["missing".into()],
            require_cisa_kev: true,
            min_risk_score: Some(90),
            ..Default::default()
        };
        assert!(!matches(&context, &route));
        route.match_mode = RoutingMatchMode::Any;
        assert!(matches(&context, &route));
        route.min_risk_score = Some(91);
        assert!(!matches(&context, &route));
        route.require_all_tags = vec!["news".into()];
        assert!(matches(&context, &route));
        route.match_mode = RoutingMatchMode::All;
        assert!(!matches(&context, &route));
    }

    #[test]
    fn risk_reputation_and_type_can_match_different_indicators() {
        let mut context = context();
        context.indicators.push(NotificationIndicator {
            indicator_type: IndicatorType::OnionUrl,
            value: "example.onion".into(),
            reputation: "Known Ransomware".into(),
            risk_score: Some(95),
            stored_risk_score: Some(95),
            enrichments: vec![NotificationEnrichment {
                provider_name: "other".into(),
                provider_type: "other".into(),
                reputation: Some("KnownRansomware".into()),
                verdict: None,
                score: None,
            }],
        });
        let mut route = NotificationRouting {
            require_cisa_kev: true,
            min_risk_score: Some(95),
            reputations: vec!["benign".into(), "KNOWN Ransomware".into()],
            indicator_types: vec!["cVe".into()],
            ..Default::default()
        };
        assert!(matches(&context, &route));
        for label in ["known_ransomware", "known-exploited", "MALICIOUS"] {
            route.reputations = vec![label.into()];
            assert!(matches(&context, &route));
        }
        route.reputations = vec!["Suspicious".into()];
        assert!(!matches(&context, &route));
        route.reputations.clear();
        for kind in ["OnionUrl", "Onion URL"] {
            route.indicator_types = vec![kind.into()];
            assert!(matches(&context, &route));
        }
        route.indicator_types = vec!["URL".into(), "IPv4".into()];
        assert!(!matches(&context, &route));
    }

    #[test]
    fn kev_requires_provider_and_exploited_label_on_the_same_result() {
        let mut context = context();
        let route = NotificationRouting {
            require_cisa_kev: true,
            ..Default::default()
        };
        context.indicators[0].enrichments[0].provider_name = "other".into();
        context.indicators[0]
            .enrichments
            .push(NotificationEnrichment {
                provider_name: "local".into(),
                provider_type: "CISA_KEV".into(),
                reputation: None,
                verdict: Some("Not Listed".into()),
                score: None,
            });
        assert!(!matches(&context, &route));
        context.indicators[0].enrichments[1].reputation = Some("knownexploited".into());
        assert!(matches(&context, &route));
    }
}
