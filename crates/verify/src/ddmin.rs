//! Classic delta-debugging minimization (`ddmin`) over lines.
//!
//! The predicate is the only oracle. Nothing here starts a process or reads
//! the filesystem.

/// A subsequence of `lines` that still fails, with no failing proper subsequence.
///
/// Empty input returns an empty vector. If `lines` itself does not fail, the
/// result is empty. Otherwise the result keeps the original order, still
/// fails, and no proper subsequence of it fails. The search is classic
/// `ddmin`: try a failing complement, then a failing subset, then a finer
/// split. A complement is kept only when it fails, so the complement of a
/// passing reduction is not the result.
#[must_use]
pub fn ddmin<F>(lines: &[String], mut fails: F) -> Vec<String>
where
    F: FnMut(&[String]) -> bool,
{
    if lines.is_empty() || !fails(lines) {
        return Vec::new();
    }
    // An empty sequence that fails has no proper subsequence. Classic ddmin
    // assumes the empty sequence passes; when it does not, it is the result.
    if fails(&[]) {
        return Vec::new();
    }

    let mut current = lines.to_vec();
    let mut subsets = 2usize;
    while current.len() >= 2 {
        let parts = chunk_ranges(current.len(), subsets);
        if let Some(reduced) = failing_complement(&current, &parts, &mut fails) {
            current = reduced;
            subsets = (subsets - 1).max(2);
            continue;
        }
        if let Some(reduced) = failing_subset(&current, &parts, &mut fails) {
            current = reduced;
            subsets = 2;
            continue;
        }
        if subsets >= current.len() {
            break;
        }
        subsets = subsets.saturating_mul(2).min(current.len());
    }
    current
}

/// Contiguous chunks whose sizes differ by at most one, covering `len`.
///
/// `subsets` is clamped to `len`, matching the classic split: each chunk is
/// `(remaining elements) / (remaining chunks)`, so the tail absorbs the remainder.
fn chunk_ranges(len: usize, subsets: usize) -> Vec<(usize, usize)> {
    let subsets = subsets.clamp(1, len);
    let mut ranges = Vec::with_capacity(subsets);
    let mut start = 0usize;
    for index in 0..subsets {
        let take = (len - start) / (subsets - index);
        let end = start + take;
        ranges.push((start, end));
        start = end;
    }
    ranges
}

fn failing_complement<F>(
    current: &[String],
    parts: &[(usize, usize)],
    fails: &mut F,
) -> Option<Vec<String>>
where
    F: FnMut(&[String]) -> bool,
{
    for &(start, end) in parts {
        if start == end {
            continue;
        }
        let mut complement = Vec::with_capacity(current.len() - (end - start));
        complement.extend_from_slice(&current[..start]);
        complement.extend_from_slice(&current[end..]);
        if fails(&complement) {
            return Some(complement);
        }
    }
    None
}

fn failing_subset<F>(
    current: &[String],
    parts: &[(usize, usize)],
    fails: &mut F,
) -> Option<Vec<String>>
where
    F: FnMut(&[String]) -> bool,
{
    for &(start, end) in parts {
        let subset = &current[start..end];
        if subset.len() < current.len() && fails(subset) {
            return Some(subset.to_vec());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::ddmin;

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().copied().map(String::from).collect()
    }

    fn contains(subset: &[String], line: &str) -> bool {
        subset.iter().any(|item| item == line)
    }

    #[test]
    fn one_failing_line_among_several() {
        let input = lines(&["alpha", "beta", "gamma", "delta"]);
        let result = ddmin(&input, |subset| contains(subset, "gamma"));
        assert_eq!(result, lines(&["gamma"]));
    }

    #[test]
    fn two_lines_that_fail_only_together_keep_order() {
        let input = lines(&["alpha", "beta", "gamma", "delta"]);
        let result = ddmin(&input, |subset| contains(subset, "beta") && contains(subset, "delta"));
        assert_eq!(result, lines(&["beta", "delta"]));
    }

    #[test]
    fn predicate_that_never_fails_returns_empty() {
        let input = lines(&["alpha", "beta", "gamma"]);
        let result = ddmin(&input, |_| false);
        assert!(result.is_empty());
    }

    #[test]
    fn empty_input_returns_empty() {
        let input: Vec<String> = Vec::new();
        let result = ddmin(&input, |_| true);
        assert!(result.is_empty());
    }

    #[test]
    fn complement_of_a_passing_reduction_is_not_returned() {
        let input = lines(&["noise-left", "need-a", "need-b", "noise-right"]);
        let fails = |subset: &[String]| contains(subset, "need-a") && contains(subset, "need-b");

        let mid = input.len() / 2;
        let reduction = input[..mid].to_vec();
        assert!(!fails(&reduction), "first half passes");
        let complement = input[mid..].to_vec();
        assert!(!fails(&complement), "complement of that reduction passes");

        let result = ddmin(&input, fails);
        assert_eq!(result, lines(&["need-a", "need-b"]));
        assert_ne!(result, complement);
        assert_ne!(result, reduction);
        assert!(fails(&result));
    }
}
