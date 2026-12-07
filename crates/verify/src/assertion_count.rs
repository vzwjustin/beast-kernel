//! Text count of assertion macros.
//!
//! Nothing here compiles the source. A count is not a contract verdict.

/// Non-overlapping occurrences of `assert!`, `assert_eq!`, and `assert_ne!`.
///
/// The word `assertions` counts as 0. `assert_eq!(1, 1)` counts as 1. Empty
/// input returns 0. This does not compile code and does not produce a verdict.
#[must_use]
pub fn assertion_count(source: &str) -> u32 {
    const MARKERS: [&str; 3] = ["assert_eq!", "assert_ne!", "assert!"];
    let mut count = 0u32;
    let mut offset = 0usize;
    while let Some((at, len)) = next_occurrence(&source[offset..], &MARKERS) {
        count = count.saturating_add(1);
        offset += at + len;
    }
    count
}

fn next_occurrence(source: &str, markers: &[&str]) -> Option<(usize, usize)> {
    let mut found: Option<(usize, usize)> = None;
    for marker in markers {
        let Some(at) = source.find(marker) else {
            continue;
        };
        let earlier = found.is_none_or(|(best_at, _)| at < best_at);
        let longer_here =
            found.is_some_and(|(best_at, best_len)| best_at == at && best_len < marker.len());
        if earlier || longer_here {
            found = Some((at, marker.len()));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::assertion_count;

    #[test]
    fn empty_input_returns_zero() {
        assert_eq!(assertion_count(""), 0);
    }

    #[test]
    fn the_word_assertions_counts_as_zero() {
        assert_eq!(assertion_count("assertions"), 0);
    }

    #[test]
    fn assert_eq_macro_counts_as_one() {
        assert_eq!(assertion_count("assert_eq!(1, 1)"), 1);
    }

    #[test]
    fn two_macros_in_one_string_count_as_two() {
        assert_eq!(assertion_count("assert!(ready); assert_ne!(1, 2)"), 2);
    }
}
