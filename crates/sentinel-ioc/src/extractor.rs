use crate::ignore::IgnoreList;
use crate::normalize;
use crate::patterns;
use crate::types::{ExtractedIndicator, ExtractionField, ExtractionInput, IndicatorType};
use regex::Match;
use std::collections::{BTreeMap, HashSet};

const SURROUNDING_TEXT_CHARS: usize = 120;

struct ExtractionState<'a> {
    seen_spans: BTreeMap<usize, usize>,
    seen_keys: &'a mut HashSet<(IndicatorType, String)>,
    max_indicators: usize,
    dedupe: bool,
}

#[derive(Debug, Default)]
pub struct IocExtractor {
    ignore_list: IgnoreList,
}

impl IocExtractor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_ignore_list(ignore_list: IgnoreList) -> Self {
        Self { ignore_list }
    }

    pub fn extract(&self, input: &ExtractionInput<'_>) -> Vec<ExtractedIndicator> {
        self.extract_internal(input, usize::MAX, false)
    }

    /// Extracts indicators until `max_indicators` distinct normalized
    /// indicators have been collected, avoiding work on inputs that would only
    /// be truncated later.
    pub fn extract_with_limit(
        &self,
        input: &ExtractionInput<'_>,
        max_indicators: usize,
    ) -> Vec<ExtractedIndicator> {
        self.extract_internal(input, max_indicators, true)
    }

    fn extract_internal(
        &self,
        input: &ExtractionInput<'_>,
        max_indicators: usize,
        dedupe: bool,
    ) -> Vec<ExtractedIndicator> {
        let mut indicators = Vec::new();
        if max_indicators == 0 {
            return indicators;
        }

        let mut seen_keys = HashSet::new();
        for field in &input.fields {
            self.extract_field(
                field,
                max_indicators,
                dedupe,
                &mut seen_keys,
                &mut indicators,
            );
            if indicators.len() >= max_indicators {
                break;
            }
        }
        indicators
    }

    fn extract_field(
        &self,
        field: &ExtractionField<'_>,
        max_indicators: usize,
        dedupe: bool,
        seen_keys: &mut HashSet<(IndicatorType, String)>,
        indicators: &mut Vec<ExtractedIndicator>,
    ) {
        let mut state = ExtractionState {
            seen_spans: BTreeMap::new(),
            seen_keys,
            max_indicators,
            dedupe,
        };

        self.scan_matches(
            field,
            patterns::url().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_url(value).map(|(normalized, indicator_type)| {
                    (
                        indicator_type,
                        normalized,
                        Some(if indicator_type == IndicatorType::OnionUrl {
                            90
                        } else {
                            80
                        }),
                    )
                })
            },
        );

        self.scan_matches(
            field,
            patterns::email().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_email(value)
                    .map(|normalized| (IndicatorType::Email, normalized, Some(75)))
            },
        );

        self.scan_matches(
            field,
            patterns::onion_domain().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_onion_domain(value)
                    .map(|normalized| (IndicatorType::OnionDomain, normalized, Some(90)))
            },
        );

        self.scan_matches(
            field,
            patterns::sha256().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_hash(value, 64)
                    .map(|normalized| (IndicatorType::Sha256, normalized, Some(85)))
            },
        );

        self.scan_matches(
            field,
            patterns::sha1().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_hash(value, 40)
                    .map(|normalized| (IndicatorType::Sha1, normalized, Some(80)))
            },
        );

        self.scan_matches(
            field,
            patterns::md5().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_hash(value, 32)
                    .map(|normalized| (IndicatorType::Md5, normalized, Some(75)))
            },
        );

        self.scan_matches(
            field,
            patterns::cve().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_cve(value)
                    .map(|normalized| (IndicatorType::Cve, normalized, Some(90)))
            },
        );

        self.scan_matches(
            field,
            patterns::mitre_technique().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_mitre_technique(value)
                    .map(|normalized| (IndicatorType::MitreAttackTechnique, normalized, Some(80)))
            },
        );

        self.scan_matches(
            field,
            patterns::ipv4().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_ipv4(value)
                    .map(|normalized| (IndicatorType::Ipv4, normalized, Some(80)))
            },
        );

        self.scan_matches(
            field,
            patterns::ipv6().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_ipv6(value)
                    .map(|normalized| (IndicatorType::Ipv6, normalized, Some(80)))
            },
        );

        self.scan_matches(
            field,
            patterns::domain().find_iter(field.text),
            &mut state,
            indicators,
            |value| {
                normalize::normalize_domain(value)
                    .map(|normalized| (IndicatorType::Domain, normalized, Some(65)))
            },
        );
    }

    fn scan_matches<'a, I, F>(
        &self,
        field: &ExtractionField<'_>,
        matches: I,
        state: &mut ExtractionState<'_>,
        indicators: &mut Vec<ExtractedIndicator>,
        normalize_match: F,
    ) where
        I: Iterator<Item = Match<'a>>,
        F: Fn(&str) -> Option<(IndicatorType, String, Option<u8>)>,
    {
        for matched in matches {
            if indicators.len() >= state.max_indicators {
                break;
            }
            if overlaps_seen(&state.seen_spans, matched.start(), matched.end()) {
                continue;
            }

            let raw = normalize::trim_indicator(matched.as_str());
            let Some((indicator_type, normalized_value, confidence_hint)) = normalize_match(raw)
            else {
                continue;
            };

            let start_offset = matched.start();
            let end_offset = matched.start() + raw.len();
            state.seen_spans.insert(start_offset, end_offset);
            let indicator = ExtractedIndicator {
                indicator_type,
                value: raw.to_string(),
                normalized_value,
                source_field: field.name.to_string(),
                start_offset,
                end_offset,
                surrounding_text: surrounding_text(field.text, start_offset, end_offset),
                confidence_hint,
            };

            if self.ignore_list.is_ignored(&indicator) {
                continue;
            }
            if state.dedupe
                && !state
                    .seen_keys
                    .insert((indicator.indicator_type, indicator.normalized_value.clone()))
            {
                continue;
            }
            indicators.push(indicator);
        }
    }
}

pub fn extract_indicators(input: &ExtractionInput<'_>) -> Vec<ExtractedIndicator> {
    IocExtractor::new().extract(input)
}

/// Extracts at most `max_indicators` distinct normalized indicators.
pub fn extract_indicators_with_limit(
    input: &ExtractionInput<'_>,
    max_indicators: usize,
) -> Vec<ExtractedIndicator> {
    IocExtractor::new().extract_with_limit(input, max_indicators)
}

fn overlaps_seen(seen_spans: &BTreeMap<usize, usize>, start: usize, end: usize) -> bool {
    // Accepted spans never overlap, so only the immediate predecessor (by
    // start offset) and the first successor can conflict with `[start, end)`.
    if let Some((_, previous_end)) = seen_spans.range(..=start).next_back() {
        if *previous_end > start {
            return true;
        }
    }
    if let Some((next_start, _)) = seen_spans.range(start..end).next() {
        if *next_start < end {
            return true;
        }
    }
    false
}

fn surrounding_text(text: &str, start: usize, end: usize) -> String {
    let context_start = floor_char_boundary(text, start.saturating_sub(SURROUNDING_TEXT_CHARS));
    let context_end = ceil_char_boundary(text, (end + SURROUNDING_TEXT_CHARS).min(text.len()));
    text[context_start..context_end].to_string()
}

fn floor_char_boundary(text: &str, mut idx: usize) -> usize {
    while idx > 0 && !text.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(text: &str, mut idx: usize) -> usize {
    while idx < text.len() && !text.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(text: &str) -> ExtractionInput<'_> {
        ExtractionInput {
            content_item_id: Some(1),
            alert_id: Some(2),
            feed_id: Some(3),
            fields: vec![ExtractionField { name: "body", text }],
        }
    }

    fn assert_contains(text: &str, indicator_type: IndicatorType, normalized: &str) {
        let indicators = extract_indicators(&input(text));
        assert!(
            indicators
                .iter()
                .any(|indicator| indicator.indicator_type == indicator_type
                    && indicator.normalized_value == normalized),
            "missing {indicator_type:?} {normalized}; got {indicators:#?}"
        );
    }

    #[test]
    fn extracts_ipv4_and_normalizes_octets() {
        assert_contains(
            "Callback 192.168.001.001 observed",
            IndicatorType::Ipv4,
            "192.168.1.1",
        );
    }

    #[test]
    fn rejects_invalid_ipv4() {
        let indicators = extract_indicators(&input("Invalid 999.1.1.1 version 1.2.3"));
        assert!(indicators
            .iter()
            .all(|i| i.indicator_type != IndicatorType::Ipv4));
    }

    #[test]
    fn extracts_ipv6() {
        assert_contains(
            "Host 2001:0db8:0000:0000:0000:ff00:0042:8329",
            IndicatorType::Ipv6,
            "2001:db8::ff00:42:8329",
        );
    }

    #[test]
    fn extracts_domain() {
        assert_contains(
            "Visit Evil.Example.NET.",
            IndicatorType::Domain,
            "evil.example.net",
        );
    }

    #[test]
    fn rejects_placeholder_domain() {
        let indicators = extract_indicators(&input("Ignore example.com and localhost"));
        assert!(indicators
            .iter()
            .all(|i| i.indicator_type != IndicatorType::Domain));
    }

    #[test]
    fn extracts_url_and_preserves_path_case() {
        assert_contains(
            "Open HTTP://Example.COM/Some/Path?q=One.",
            IndicatorType::Url,
            "http://example.com/Some/Path?q=One",
        );
    }

    #[test]
    fn extracts_email() {
        assert_contains(
            "Contact User@Example.ORG.",
            IndicatorType::Email,
            "user@example.org",
        );
    }

    #[test]
    fn extracts_hashes() {
        assert_contains(
            "md5 D41D8CD98F00B204E9800998ECF8427E",
            IndicatorType::Md5,
            "d41d8cd98f00b204e9800998ecf8427e",
        );
        assert_contains(
            "sha1 DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
            IndicatorType::Sha1,
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        );
        assert_contains(
            "sha256 E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            IndicatorType::Sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
    }

    #[test]
    fn extracts_cve() {
        assert_contains(
            "Patch cve-2025-12345 now",
            IndicatorType::Cve,
            "CVE-2025-12345",
        );
    }

    #[test]
    fn extracts_mitre_attack_technique() {
        assert_contains(
            "Observed t1059.001",
            IndicatorType::MitreAttackTechnique,
            "T1059.001",
        );
    }

    #[test]
    fn extracts_onion_domain_and_url() {
        let onion = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd.onion";
        assert_contains(
            &format!("Leak at {onion}"),
            IndicatorType::OnionDomain,
            onion,
        );
        assert_contains(
            &format!("Leak at http://{onion}/post"),
            IndicatorType::OnionUrl,
            &format!("http://{onion}/post"),
        );
    }

    #[test]
    fn tracks_source_offsets_and_context() {
        let text = "prefix CVE-2025-12345 suffix";
        let indicators = extract_indicators(&input(text));
        let cve = indicators
            .iter()
            .find(|indicator| indicator.indicator_type == IndicatorType::Cve)
            .expect("CVE extracted");

        assert_eq!(cve.source_field, "body");
        assert_eq!(cve.start_offset, 7);
        assert_eq!(cve.end_offset, 21);
        assert_eq!(cve.surrounding_text, text);
    }

    #[test]
    fn nested_url_components_do_not_duplicate_indicators() {
        let text = "Seen at http://192.0.2.10/evil/path and evil.example.net";
        let indicators = extract_indicators(&input(text));

        let urls = indicators
            .iter()
            .filter(|indicator| indicator.indicator_type == IndicatorType::Url)
            .map(|indicator| indicator.normalized_value.as_str())
            .collect::<Vec<_>>();
        assert_eq!(urls, vec!["http://192.0.2.10/evil/path"]);

        assert!(
            indicators
                .iter()
                .all(|indicator| indicator.indicator_type != IndicatorType::Ipv4),
            "IP nested inside an accepted URL must be skipped: {indicators:#?}"
        );

        let domains = indicators
            .iter()
            .filter(|indicator| indicator.indicator_type == IndicatorType::Domain)
            .map(|indicator| indicator.normalized_value.as_str())
            .collect::<Vec<_>>();
        assert_eq!(domains, vec!["evil.example.net"]);
    }

    #[test]
    fn extracts_one_thousand_non_overlapping_cves() {
        let mut text = String::new();
        for id in 0..1000 {
            text.push_str(&format!("CVE-2025-{id:05} "));
        }

        let indicators = extract_indicators(&input(&text));
        let cves = indicators
            .iter()
            .filter(|indicator| indicator.indicator_type == IndicatorType::Cve)
            .collect::<Vec<_>>();

        assert_eq!(cves.len(), 1000);
        assert_eq!(cves[0].normalized_value, "CVE-2025-00000");
        assert_eq!(cves[999].normalized_value, "CVE-2025-00999");
    }

    #[test]
    fn extract_with_limit_stops_at_requested_count() {
        let mut text = String::new();
        for id in 0..800 {
            text.push_str(&format!("CVE-2025-{id:05} "));
        }
        let input = input(&text);

        let limited = extract_indicators_with_limit(&input, 250);
        assert_eq!(limited.len(), 250);
        assert!(limited
            .iter()
            .all(|indicator| indicator.indicator_type == IndicatorType::Cve));
        assert_eq!(limited[249].normalized_value, "CVE-2025-00249");
        assert!(extract_indicators_with_limit(&input, 0).is_empty());
    }

    #[test]
    fn ignore_list_filters_domains_and_private_ips() {
        let ignore_list = IgnoreList::new()
            .with_domain("evil.example.net")
            .ignore_private_ips(true);
        let extractor = IocExtractor::with_ignore_list(ignore_list);
        let indicators = extractor.extract(&input("evil.example.net 10.1.2.3 8.8.8.8"));

        assert!(!indicators
            .iter()
            .any(|indicator| indicator.normalized_value == "evil.example.net"));
        assert!(!indicators
            .iter()
            .any(|indicator| indicator.normalized_value == "10.1.2.3"));
        assert!(indicators
            .iter()
            .any(|indicator| indicator.normalized_value == "8.8.8.8"));
    }
}
