// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::parse_hv_params;
use test_with_tracing::test;

// Test: Parse no parameters, a floor on the periodic synthetic timers, and a floor of zero; then a
//       negative floor, a bare key (which reads as "true"), and an unknown parameter.
// Expected: No parameters keep the backend's default floor; the floors parse to their values; the
//       others fail.
#[test]
fn parses_the_periodic_timer_floor() {
    assert_eq!(parse_hv_params(&[]).unwrap(), None);
    let floor = |value| parse_hv_params(&[("stimer_floor_ms", value)]);
    assert_eq!(floor("20").unwrap(), Some(20));
    assert_eq!(floor("0").unwrap(), Some(0));
    assert!(floor("-1").is_err());
    assert!(floor("true").is_err());
    assert!(parse_hv_params(&[("timer_floor", "20")]).is_err());
}
