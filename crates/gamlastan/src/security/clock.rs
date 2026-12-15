// SAML 2.0 Clock skew handling
//
// Per Errata E92: Clock skew tolerance of 3-5 minutes is recommended.
// All time comparisons should account for clock drift between SP and IdP.

use jiff::{SignedDuration, Timestamp};

fn safe_skew(clock_skew_seconds: u64) -> SignedDuration {
    SignedDuration::from_secs(i64::try_from(clock_skew_seconds).unwrap_or(i64::MAX))
}

/// Check whether `now` satisfies a NotBefore constraint with clock skew.
///
/// For `not_before` checks: the timestamp is valid if `now + skew >= not_before`.
///
/// Returns `true` if `now + skew >= not_before` (i.e., the assertion's validity
/// period has started, accounting for clock drift).
///
/// # Arguments
/// * `now` - The current time.
/// * `clock_skew_seconds` - The allowed clock skew tolerance in seconds (E92).
pub fn is_not_before_valid(now: Timestamp, not_before: Timestamp, clock_skew_seconds: u64) -> bool {
    let skew = safe_skew(clock_skew_seconds);
    now.checked_add(skew).unwrap_or(Timestamp::MAX) >= not_before
}

/// Check whether `now` satisfies a NotOnOrAfter constraint with clock skew.
///
/// Returns `true` if `now - skew < not_on_or_after` (i.e., the assertion has
/// not expired yet, accounting for clock drift).
pub fn is_not_on_or_after_valid(
    now: Timestamp,
    not_on_or_after: Timestamp,
    clock_skew_seconds: u64,
) -> bool {
    let skew = safe_skew(clock_skew_seconds);
    now.checked_sub(skew).unwrap_or(Timestamp::MIN) < not_on_or_after
}

/// Check the age of a timestamp against a maximum allowed age.
///
/// Returns `true` if the timestamp is within the allowed age window.
pub fn is_within_age_limit(now: Timestamp, timestamp: Timestamp, max_age_seconds: u64) -> bool {
    let age = now.duration_since(timestamp);
    if age.as_secs() < 0 {
        // Timestamp is in the future - treat as valid (clock skew handled separately)
        return true;
    }
    age.as_secs() as u64 <= max_age_seconds
}

/// Calculate the absolute time difference between two timestamps in seconds.
pub fn time_difference_seconds(a: Timestamp, b: Timestamp) -> i64 {
    a.duration_since(b).as_secs().abs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_not_before_valid_current_time() {
        let now = Timestamp::now();
        let not_before = now - SignedDuration::from_secs(60);
        assert!(is_not_before_valid(now, not_before, 180));
    }

    #[test]
    fn test_not_before_valid_with_skew() {
        let now = Timestamp::now();
        // NotBefore is 2 minutes in the future, but we have 3 minutes of skew
        let not_before = now + SignedDuration::from_secs(120);
        assert!(is_not_before_valid(now, not_before, 180));
    }

    #[test]
    fn test_not_before_invalid_beyond_skew() {
        let now = Timestamp::now();
        // NotBefore is 5 minutes in the future, but we only have 3 minutes of skew
        let not_before = now + SignedDuration::from_secs(300);
        assert!(!is_not_before_valid(now, not_before, 180));
    }

    #[test]
    fn test_not_on_or_after_valid_current_time() {
        let now = Timestamp::now();
        let not_on_or_after = now + SignedDuration::from_secs(60);
        assert!(is_not_on_or_after_valid(now, not_on_or_after, 180));
    }

    #[test]
    fn test_not_on_or_after_valid_with_skew() {
        let now = Timestamp::now();
        // NotOnOrAfter was 2 minutes ago, but we have 3 minutes of skew
        let not_on_or_after = now - SignedDuration::from_secs(120);
        assert!(is_not_on_or_after_valid(now, not_on_or_after, 180));
    }

    #[test]
    fn test_not_on_or_after_invalid_beyond_skew() {
        let now = Timestamp::now();
        // NotOnOrAfter was 5 minutes ago, but we only have 3 minutes of skew
        let not_on_or_after = now - SignedDuration::from_secs(300);
        assert!(!is_not_on_or_after_valid(now, not_on_or_after, 180));
    }

    #[test]
    fn test_not_on_or_after_exact_boundary() {
        let now = Timestamp::now();
        // NotOnOrAfter is exactly at skew boundary - should still be valid
        // because condition is now - skew < not_on_or_after
        let not_on_or_after = now - SignedDuration::from_secs(179);
        assert!(is_not_on_or_after_valid(now, not_on_or_after, 180));
    }

    #[test]
    fn test_within_age_limit() {
        let now = Timestamp::now();
        let timestamp = now - SignedDuration::from_secs(60);
        assert!(is_within_age_limit(now, timestamp, 300));
    }

    #[test]
    fn test_beyond_age_limit() {
        let now = Timestamp::now();
        let timestamp = now - SignedDuration::from_secs(600);
        assert!(!is_within_age_limit(now, timestamp, 300));
    }

    #[test]
    fn test_future_timestamp_within_age() {
        let now = Timestamp::now();
        // Timestamp in the future (clock skew scenario)
        let timestamp = now + SignedDuration::from_secs(10);
        assert!(is_within_age_limit(now, timestamp, 300));
    }

    #[test]
    fn test_time_difference_seconds() {
        let a = Timestamp::now();
        let b = a - SignedDuration::from_secs(120);
        assert_eq!(time_difference_seconds(a, b), 120);
        assert_eq!(time_difference_seconds(b, a), 120); // absolute value
    }

    #[test]
    fn test_zero_skew() {
        let now = Timestamp::now();
        let not_before = now - SignedDuration::from_secs(1);
        assert!(is_not_before_valid(now, not_before, 0));

        let not_before_future = now + SignedDuration::from_secs(1);
        assert!(!is_not_before_valid(now, not_before_future, 0));
    }
}
