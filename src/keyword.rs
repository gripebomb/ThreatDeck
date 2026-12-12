use crate::types::{Keyword, MatchResult};
use anyhow::Result;
use regex::Regex;

/// A snapshot of the selected rule. Disabled rules can be tested without enabling them.
pub struct KeywordTest {
    pub keyword: Keyword,
    pub input: String,
    pub results: Vec<MatchResult>,
    compiled: Result<Option<Regex>, String>,
}

impl KeywordTest {
    pub fn new(keyword: Keyword) -> Self {
        let compiled = keyword
            .is_regex
            .then(|| KeywordEngine::compile_regex(&keyword.pattern, keyword.case_sensitive))
            .transpose()
            .map_err(|e| e.to_string());
        Self {
            keyword,
            input: String::new(),
            results: Vec::new(),
            compiled,
        }
    }

    pub fn error(&self) -> Option<&str> {
        self.compiled.as_ref().err().map(String::as_str)
    }

    pub fn evaluate(&mut self) {
        self.results = match &self.compiled {
            Ok(Some(re)) => KeywordEngine::match_regex(&self.input, &self.keyword, re),
            Ok(None) => KeywordEngine::match_simple(&self.input, &self.keyword),
            Err(_) => return,
        };
    }
}

pub struct KeywordEngine;

impl KeywordEngine {
    pub fn check_content(content: &str, keywords: &[Keyword]) -> Vec<MatchResult> {
        let mut results = Vec::new();
        for kw in keywords {
            if !kw.enabled {
                continue;
            }
            let matches = if kw.is_regex {
                let Ok(re) = Self::compile_regex(&kw.pattern, kw.case_sensitive) else {
                    continue;
                };
                Self::match_regex(content, kw, &re)
            } else {
                Self::match_simple(content, kw)
            };
            results.extend(matches);
        }
        results
    }

    fn match_simple(content: &str, kw: &Keyword) -> Vec<MatchResult> {
        if kw.pattern.is_empty() {
            return Vec::new();
        }

        let mut results = Vec::new();
        if kw.case_sensitive {
            let pattern = kw.pattern.as_str();
            let mut start = 0;
            while start <= content.len() {
                let Some(pos) = content[start..].find(pattern) else {
                    break;
                };
                let absolute_start = start + pos;
                let absolute_end = absolute_start + pattern.len();
                results.push(Self::match_result(
                    kw,
                    &content[absolute_start..absolute_end],
                    (absolute_start, absolute_end),
                ));
                // Advance by one full character: `absolute_start + 1` would land
                // inside a multi-byte code point and panic on the next slice.
                start = absolute_start + Self::first_char_len(&content[absolute_start..]);
            }
        } else {
            // Lowercase per character to mirror how `content` is lowered
            // below. `str::to_lowercase` applies context-sensitive special
            // casing (e.g. Greek final sigma), which would not match the
            // character-by-character lowering used for the haystack.
            let pattern_lower: String = kw.pattern.chars().flat_map(char::to_lowercase).collect();
            if pattern_lower.is_empty() {
                return Vec::new();
            }

            // Lowercase each character individually. `str::to_lowercase` can
            // change byte lengths (e.g. `İ` -> `i` + U+0307), so track for every
            // byte in `lowered` the span of the original character that produced
            // it. Matches in `lowered` are then mapped back to original spans.
            let mut lowered = String::with_capacity(content.len());
            let mut original_spans: Vec<(usize, usize)> = Vec::with_capacity(content.len());
            for (original_start, ch) in content.char_indices() {
                let original_end = original_start + ch.len_utf8();
                for lower_ch in ch.to_lowercase() {
                    lowered.push(lower_ch);
                    for _ in 0..lower_ch.len_utf8() {
                        original_spans.push((original_start, original_end));
                    }
                }
            }

            let mut start = 0;
            while start <= lowered.len() {
                let Some(pos) = lowered[start..].find(&pattern_lower) else {
                    break;
                };
                let absolute_start = start + pos;
                let absolute_end = absolute_start + pattern_lower.len();
                let original_start = original_spans[absolute_start].0;
                let original_end = original_spans[absolute_end - 1].1;
                if content.is_char_boundary(original_start)
                    && content.is_char_boundary(original_end)
                {
                    results.push(Self::match_result(
                        kw,
                        &content[original_start..original_end],
                        (original_start, original_end),
                    ));
                }
                start = absolute_start + Self::first_char_len(&lowered[absolute_start..]);
            }
        }
        results
    }

    fn first_char_len(text: &str) -> usize {
        text.chars().next().map(char::len_utf8).unwrap_or(1)
    }

    fn match_result(kw: &Keyword, matched: &str, position: (usize, usize)) -> MatchResult {
        MatchResult {
            keyword_id: kw.id,
            pattern: kw.pattern.clone(),
            criticality: kw.criticality,
            matched_text: matched.to_string(),
            position,
        }
    }

    fn match_regex(content: &str, kw: &Keyword, re: &Regex) -> Vec<MatchResult> {
        re.find_iter(content)
            .map(|m| Self::match_result(kw, m.as_str(), (m.start(), m.end())))
            .collect()
    }

    pub fn compile_regex(pattern: &str, case_sensitive: bool) -> Result<Regex> {
        let flags = if case_sensitive { "" } else { "(?i)" };
        let full_pattern = format!("{}{}", flags, pattern);
        Regex::new(&full_pattern).map_err(|e| anyhow::anyhow!("Invalid regex: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Criticality;

    fn keyword(pattern: &str, case_sensitive: bool) -> Keyword {
        Keyword {
            id: 1,
            pattern: pattern.to_string(),
            is_regex: false,
            case_sensitive,
            criticality: Criticality::High,
            enabled: true,
            created_at: chrono::Utc::now(),
        }
    }

    fn assert_valid_slice(content: &str, result: &MatchResult) {
        let (start, end) = result.position;
        assert!(content.is_char_boundary(start));
        assert!(content.is_char_boundary(end));
        assert!(start < end);
        assert_eq!(&content[start..end], result.matched_text);
    }

    #[test]
    fn case_insensitive_i_with_dot_does_not_panic() {
        let content = "\u{0130}";
        let results = KeywordEngine::check_content(content, &[keyword("i", false)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_text, "\u{0130}");
        assert_eq!(results[0].position, (0, 2));
        assert_valid_slice(content, &results[0]);
    }

    #[test]
    fn case_insensitive_i_with_dot_followed_by_i_does_not_panic() {
        let content = "\u{0130}i";
        let results = KeywordEngine::check_content(content, &[keyword("i", false)]);
        assert_eq!(results.len(), 2);
        for result in &results {
            assert_valid_slice(content, result);
        }
        assert_eq!(results[0].position, (0, 2));
        assert_eq!(results[1].position, (2, 3));
    }

    #[test]
    fn case_sensitive_multibyte_advance_does_not_panic() {
        let content = "a\u{e9}b";
        let results = KeywordEngine::check_content(content, &[keyword("a", true)]);
        assert_eq!(results.len(), 1);
        assert_valid_slice(content, &results[0]);
        assert_eq!(results[0].position, (0, 1));
    }

    #[test]
    fn case_sensitive_multibyte_pattern() {
        let content = "Stra\u{df}e";
        let results = KeywordEngine::check_content(content, &[keyword("\u{df}", true)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_text, "\u{df}");
        assert_eq!(results[0].position, (4, 6));
        assert_valid_slice(content, &results[0]);
    }

    #[test]
    fn case_insensitive_multibyte_pattern_maps_back_to_original() {
        let content = "caf\u{e9}";
        let results = KeywordEngine::check_content(content, &[keyword("\u{c9}", false)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_text, "\u{e9}");
        assert_eq!(results[0].position, (3, 5));
        assert_valid_slice(content, &results[0]);
    }

    #[test]
    fn case_insensitive_greek_sigma_matches() {
        let results = KeywordEngine::check_content("\u{03c3}", &[keyword("\u{03a3}", false)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_text, "\u{03c3}");

        // A word-final capital sigma must lower to a normal sigma to match
        // the per-character lowering of the haystack.
        let content = "\u{0391}\u{03a3}";
        let results = KeywordEngine::check_content(content, &[keyword("\u{0391}\u{03a3}", false)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].position, (0, content.len()));
    }

    #[test]
    fn case_insensitive_eszett_pattern_matches_same_bytes() {
        let content = "STRA\u{df}E";
        let results = KeywordEngine::check_content(content, &[keyword("stra\u{df}e", false)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].matched_text, content);
        assert_eq!(results[0].position, (0, content.len()));
    }

    #[test]
    fn emoji_prefixed_keyword_maps_correctly() {
        let content = "\u{1f525} breach";
        let results = KeywordEngine::check_content(content, &[keyword("BREACH", false)]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].position, (5, 11));
        assert_valid_slice(content, &results[0]);
    }

    #[test]
    fn empty_pattern_returns_no_matches() {
        assert!(KeywordEngine::check_content("anything", &[keyword("", false)]).is_empty());
        assert!(KeywordEngine::check_content("anything", &[keyword("", true)]).is_empty());
    }

    #[test]
    fn overlapping_ascii_matches_are_reported() {
        let content = "aaa";
        let results = KeywordEngine::check_content(content, &[keyword("aa", false)]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].position, (0, 2));
        assert_eq!(results[1].position, (1, 3));
        for result in &results {
            assert_valid_slice(content, result);
        }
    }

    #[test]
    fn overlapping_ascii_matches_are_reported_case_sensitive() {
        let content = "aaa";
        let results = KeywordEngine::check_content(content, &[keyword("aa", true)]);
        assert_eq!(results.len(), 2);
        for result in &results {
            assert_valid_slice(content, result);
        }
    }
}
