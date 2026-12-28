// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of
// this file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent
// versions as allowed by the RPL, and You may not copy or use this file in either source code
// or executable form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT
// WARRANTY OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH
// WARRANTIES, INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
// PARTICULAR PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language
// governing rights and limitations under the RPL.

use crate::detections::rule::matchers::{PipeElement, SigmaPatternToken, parse_sigma_pattern};
use crate::detections::utils;

/// Since regex matching is slow, patterns that allow it are instead matched with the faster
/// std::string methods (len/starts_with/ends_with/contains) via this enum.
#[derive(PartialEq, Debug)]
pub enum FastMatch {
    Exact(String),
    StartsWith(String),
    EndsWith(String),
    Contains(String),
    // Produced by a leading "|all" modifier (a key such as "|all" with no field name); matched
    // the same way as Contains, but kept distinct so that callers can tell the two apart.
    AllOnly(String),
}

/// Use the same one-character case equivalence as regex `(?i)`. Lowercasing misses
/// Greek final sigma (ς ≡ σ) and can expand a single character (İ) into two.
fn simple_fold(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_lowercase();
    }
    unicode_case_mapping::case_folded(c)
        .and_then(|cp| char::from_u32(cp.get()))
        .unwrap_or(c)
}

/// Reuse the batch index's buffers across records.
pub(crate) fn fold_key_into(value: &str, out: &mut String) {
    out.clear();
    if value.is_ascii() {
        out.push_str(value);
        out.make_ascii_lowercase();
    } else {
        out.extend(value.chars().map(simple_fold));
    }
}

/// Rule literals and channel prefilters must produce the same keys as the batch index.
pub(crate) fn fold_key(value: &str) -> String {
    let mut key = String::with_capacity(value.len());
    fold_key_into(value, &mut key);
    key
}

/// Allocation-free, case-insensitive literal equality.
pub fn eq_ignore_case(event_value_str: &str, match_str: &str) -> bool {
    if event_value_str.eq_ignore_ascii_case(match_str) {
        return true;
    }
    // If the shared byte span is ASCII on both sides, a longer suffix cannot
    // change the result. Avoid scanning a long field for a short literal.
    let len = event_value_str.len().min(match_str.len());
    if event_value_str.as_bytes()[..len].is_ascii() && match_str.as_bytes()[..len].is_ascii() {
        return false;
    }
    event_value_str
        .chars()
        .map(simple_fold)
        .eq(match_str.chars().map(simple_fold))
}

/// ASCII case-insensitive starts_with. Returns None when the event value is not pure ASCII, in
/// which case the caller has to fall back to a regex match.
pub fn starts_with_ignore_case(event_value_str: &str, match_str: &str) -> Option<bool> {
    let len = match_str.len();
    if len > event_value_str.len() {
        return Some(false);
    }
    // ASCII only, because multibyte characters would cause an index out of bounds.
    if event_value_str.is_ascii() {
        let match_result = match_str.eq_ignore_ascii_case(&event_value_str[0..len]);
        return Some(match_result);
    }
    None
}

/// ASCII case-insensitive ends_with. Returns None when the event value is not pure ASCII, in
/// which case the caller has to fall back to a regex match.
pub fn ends_with_ignore_case(event_value_str: &str, match_str: &str) -> Option<bool> {
    let len1 = match_str.len();
    let len2 = event_value_str.len();
    if len1 > len2 {
        return Some(false);
    }
    // ASCII only, because multibyte characters would cause an index out of bounds.
    if event_value_str.is_ascii() {
        let match_result = match_str.eq_ignore_ascii_case(&event_value_str[len2 - len1..]);
        return Some(match_result);
    }
    None
}

/// Converts a wildcard pattern to FastMatch operations backed by the faster std::string methods
/// (len/starts_with/ends_with/contains) where possible, returning None for patterns that only
/// the regex engine can handle. When `ignore_case` is true, Contains patterns are stored
/// lowercased and check_fast_match() lowercases the event value before comparing;
/// Exact uses Unicode simple case folding. StartsWith/EndsWith fall back to regex for Unicode.
pub fn convert_to_fast_match(pattern: &str, ignore_case: bool) -> Option<Vec<FastMatch>> {
    let tokens = parse_sigma_pattern(pattern);
    let contains_raw_wildcard = pattern
        .chars()
        .any(|character| matches!(character, '*' | '?'));

    // `?`, complex `*` layouts, and non-ASCII patterns containing wildcard characters are
    // evaluated by the regex path. This includes escaped wildcards in non-ASCII patterns because
    // the wildcard fast paths cannot cover all Unicode case equivalences.
    if tokens
        .iter()
        .any(|token| matches!(token, SigmaPatternToken::AnyChar))
        || (!pattern.is_ascii() && contains_raw_wildcard)
    {
        return None;
    }

    let normalized_contains = |value: &str| {
        if ignore_case {
            value.to_lowercase()
        } else {
            value.to_string()
        }
    };

    match tokens.as_slice() {
        [] => Some(vec![FastMatch::Exact(String::new())]),
        [SigmaPatternToken::Literal(value)] => Some(vec![FastMatch::Exact(value.clone())]),
        [SigmaPatternToken::AnyChars] => Some(vec![FastMatch::EndsWith(String::new())]),
        [SigmaPatternToken::AnyChars, SigmaPatternToken::AnyChars] => {
            Some(vec![FastMatch::Contains(String::new())])
        }
        [
            SigmaPatternToken::Literal(value),
            SigmaPatternToken::AnyChars,
        ] => Some(vec![FastMatch::StartsWith(value.clone())]),
        [
            SigmaPatternToken::AnyChars,
            SigmaPatternToken::Literal(value),
        ] => Some(vec![FastMatch::EndsWith(value.clone())]),
        [
            SigmaPatternToken::AnyChars,
            SigmaPatternToken::Literal(value),
            SigmaPatternToken::AnyChars,
        ] => Some(vec![FastMatch::Contains(normalized_contains(value))]),
        _ => None,
    }
}

/// Converts a contains-wrapped keyless `|all` pattern without encoding its match type in the
/// pattern string. Keeping this intent out of band prevents ordinary user values such as
/// `allOnly*` from colliding with an internal marker.
pub fn convert_to_all_only_fast_match(pattern: &str) -> Option<Vec<FastMatch>> {
    let mut fast_matchers = convert_to_fast_match(pattern, true)?;
    if fast_matchers.len() != 1 {
        return None;
    }

    let value = match fast_matchers.pop().unwrap() {
        FastMatch::Contains(value) => value,
        FastMatch::EndsWith(value) if value.is_empty() => value,
        _ => return None,
    };
    Some(vec![FastMatch::AllOnly(value)])
}

/// Evaluates the fast matchers against a field value. Returns None when the fast path cannot
/// decide (a non-ASCII value in a starts_with/ends_with comparison); the caller then falls back
/// to the regex match. A matcher list with more than one element holds alternative variants of a
/// single pattern (for example, base64offset alignments), so any one Contains hit is a match;
/// base64 is case-sensitive, which is why that branch compares without lowercasing.
pub fn check_fast_match(
    pipes: &[PipeElement],
    event_value_str: &str,
    fast_matcher: &[FastMatch],
) -> Option<bool> {
    if fast_matcher.len() == 1 {
        match &fast_matcher[0] {
            FastMatch::Exact(s) => Some(eq_ignore_case(event_value_str, s)),
            FastMatch::StartsWith(s) => {
                if pipes.contains(&PipeElement::Cased) {
                    Some(event_value_str.starts_with(s))
                } else {
                    starts_with_ignore_case(event_value_str, s)
                }
            }
            FastMatch::EndsWith(s) => {
                if pipes.contains(&PipeElement::Cased) {
                    Some(event_value_str.ends_with(s))
                } else {
                    ends_with_ignore_case(event_value_str, s)
                }
            }
            FastMatch::Contains(s) | FastMatch::AllOnly(s) => {
                if pipes.contains(&PipeElement::Cased)
                    || pipes.contains(&PipeElement::Base64)
                    || pipes.contains(&PipeElement::Base64offset)
                {
                    Some(utils::contains_str(event_value_str, s))
                } else {
                    Some(utils::contains_str(&event_value_str.to_lowercase(), s))
                }
            }
        }
    } else {
        Some(fast_matcher.iter().any(|fm| match fm {
            FastMatch::Contains(s) => utils::contains_str(event_value_str, s),
            // Variant lists are only ever built from Contains entries.
            _ => false,
        }))
    }
}

#[cfg(test)]
mod tests {
    use crate::detections::rule::fast_match::{
        FastMatch, convert_to_all_only_fast_match, convert_to_fast_match, ends_with_ignore_case,
        eq_ignore_case, starts_with_ignore_case,
    };

    #[test]
    fn test_eq_ignore_case() {
        assert!(eq_ignore_case("abc", "abc"));
        assert!(eq_ignore_case("AbC", "abc"));
        assert!(!eq_ignore_case("abc", "ab"));
        assert!(!eq_ignore_case("ab", "abc"));
        assert!(eq_ignore_case("über", "ÜBER"));
        assert!(eq_ignore_case("café", "CAFÉ"));
        assert!(eq_ignore_case("привет", "Привет"));
        assert!(!eq_ignore_case("über", "unter"));
    }

    #[test]
    fn unicode_exact_matches_use_the_same_folding_as_regex() {
        for (literal, value, expected) in [
            ("κόσμος", "ΚΌΣΜΟΣ", true), // Greek final sigma
            ("µ", "Μ", true),
            ("s", "ſ", true),
            ("Keys", "Keys", true), // different UTF-8 byte lengths
            ("ß", "ẞ", true),
            ("İ", "i\u{307}", false), // lowercasing would expand this into two characters
            ("straße", "STRASSE", false),
            ("é", "e\u{301}", false),
            ("a", "aK", false),
            ("", "µ", false),
        ] {
            let re = regex::Regex::new(&format!(r"(?i)\A{}\z", regex::escape(literal))).unwrap();
            assert_eq!(re.is_match(value), expected, "{literal} / {value}");
            assert_eq!(
                eq_ignore_case(value, literal),
                expected,
                "{literal} / {value}"
            );
            assert_eq!(
                eq_ignore_case(literal, value),
                expected,
                "{value} / {literal}"
            );
        }
    }

    #[test]
    fn test_starts_with_ignore_case() {
        assert!(starts_with_ignore_case("abc", "ab").unwrap(),);
        assert!(starts_with_ignore_case("AbC", "ab").unwrap(),);
        assert!(!starts_with_ignore_case("abc", "abcd").unwrap(),);
        assert!(!starts_with_ignore_case("aab", "ab").unwrap(),);
    }

    #[test]
    fn test_ends_with_ignore_case() {
        assert!(ends_with_ignore_case("abc", "bc").unwrap());
        assert!(ends_with_ignore_case("AbC", "bc").unwrap());
        assert!(!ends_with_ignore_case("bc", "bcd").unwrap());
        assert!(!ends_with_ignore_case("bcd", "abc").unwrap());
    }

    #[test]
    fn test_convert_to_fast_match() {
        assert_eq!(convert_to_fast_match("ab?", true), None);
        assert_eq!(convert_to_fast_match("a*c", true), None);
        assert_eq!(convert_to_fast_match("*a*b", true), None);
        assert_eq!(convert_to_fast_match("*a*b*", true), None);
        assert_eq!(
            convert_to_fast_match(r"a\*", true).unwrap(),
            vec![FastMatch::Exact("a*".to_string())]
        );
        assert_eq!(
            convert_to_fast_match(r"a\\\*", true).unwrap(),
            vec![FastMatch::Exact(r"a\*".to_string())]
        );
        assert_eq!(
            convert_to_fast_match("abc*", true).unwrap(),
            vec![FastMatch::StartsWith("abc".to_string())]
        );
        assert_eq!(
            convert_to_fast_match(r"abc\\*", true).unwrap(),
            vec![FastMatch::StartsWith(r"abc\".to_string())]
        );
        assert_eq!(
            convert_to_fast_match(r"C:\Windows\\*", true).unwrap(),
            vec![FastMatch::StartsWith(r"C:\Windows\".to_string())]
        );
        assert_eq!(
            convert_to_fast_match("*abc", true).unwrap(),
            vec![FastMatch::EndsWith("abc".to_string())]
        );
        assert_eq!(
            convert_to_fast_match("*abc*", true).unwrap(),
            vec![FastMatch::Contains("abc".to_string())]
        );
        assert_eq!(
            convert_to_fast_match("abc", true).unwrap(),
            vec![FastMatch::Exact("abc".to_string())]
        );
        assert_eq!(
            convert_to_fast_match("あいう", true).unwrap(),
            vec![FastMatch::Exact("あいう".to_string())]
        );
        assert_eq!(
            convert_to_fast_match(r"\\\\127.0.0.1\\", true).unwrap(),
            vec![FastMatch::Exact(r"\\127.0.0.1\".to_string())]
        );
        assert_eq!(
            convert_to_fast_match(r"\\\\\*\\IPC$", true).unwrap(),
            vec![FastMatch::Exact(r"\\*\IPC$".to_string())]
        );
        assert_eq!(
            convert_to_fast_match("allOnly*", true).unwrap(),
            vec![FastMatch::StartsWith("allOnly".to_string())]
        );
        assert_eq!(
            convert_to_all_only_fast_match("*allOnly*").unwrap(),
            vec![FastMatch::AllOnly("allonly".to_string())]
        );
        assert_eq!(
            convert_to_all_only_fast_match("*").unwrap(),
            vec![FastMatch::AllOnly(String::new())]
        );
    }
}
