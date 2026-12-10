//! The `grpc-timeout` header: how long the caller will wait for the call.

use std::time::Duration;

/// Parse a `grpc-timeout` value: up to 8 digits and a unit (H M S m u n).
pub(crate) fn parse(v: &http::HeaderValue) -> Option<Duration> {
    let s = v.to_str().ok()?;
    if s.len() < 2 || s.len() > 9 {
        return None;
    }
    let (n, unit) = s.split_at(s.len() - 1);
    if !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = n.parse().ok()?;
    Some(match unit {
        "H" => Duration::from_secs(n * 3600),
        "M" => Duration::from_secs(n * 60),
        "S" => Duration::from_secs(n),
        "m" => Duration::from_millis(n),
        "u" => Duration::from_micros(n),
        "n" => Duration::from_nanos(n),
        _ => return None,
    })
}

pub(crate) fn of(h: &http::HeaderMap) -> Option<Duration> {
    h.get("grpc-timeout").and_then(parse)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn units() {
        let p = |s: &str| parse(&http::HeaderValue::from_str(s).unwrap());
        assert_eq!(p("5S"), Some(Duration::from_secs(5)));
        assert_eq!(p("250m"), Some(Duration::from_millis(250)));
        assert_eq!(p("2H"), Some(Duration::from_secs(7200)));
        assert_eq!(p("99999999n"), Some(Duration::from_nanos(99999999)));
        assert_eq!(p("123456789m"), None);
        assert_eq!(p("S"), None);
        assert_eq!(p("-1S"), None);
        assert_eq!(p("10x"), None);
    }
}
