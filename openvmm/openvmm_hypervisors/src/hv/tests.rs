// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::HvParams;
use super::parse_hv_params;
use test_with_tracing::test;

// Test: Parse no parameters, a floor on the periodic synthetic timers, and a floor of zero; then a
//       negative floor, a bare key (which reads as "true"), and an unknown parameter.
// Expected: No parameters keep the backend's defaults; the floors parse to their values; the
//       others fail.
#[test]
fn parses_the_periodic_timer_floor() {
    assert_eq!(parse_hv_params(&[]).unwrap(), HvParams::default());
    let floor = |value| parse_hv_params(&[("stimer_floor_ms", value)]).map(|p| p.stimer_floor_ms);
    assert_eq!(floor("20").unwrap(), Some(20));
    assert_eq!(floor("0").unwrap(), Some(0));
    assert!(floor("-1").is_err());
    assert!(floor("true").is_err());
    assert!(parse_hv_params(&[("timer_floor", "20")]).is_err());
}

// Test: Parse each stage, a stage with a floor, then a bare `stage` (which reads as "true"), an
//       unknown stage, and a stage in capitals.
// Expected: `a` keeps stage A, and `b` doesn't; the floor parses beside the stage; the others
//       fail.
#[test]
fn parses_the_stage() {
    let stage = |value| parse_hv_params(&[("stage", value)]).map(|p| p.keep_stage_a);
    assert_eq!(stage("a").unwrap(), Some(true));
    assert_eq!(stage("b").unwrap(), Some(false));
    assert_eq!(
        parse_hv_params(&[("stimer_floor_ms", "20"), ("stage", "b")]).unwrap(),
        HvParams {
            stimer_floor_ms: Some(20),
            keep_stage_a: Some(false),
        }
    );
    assert!(stage("true").is_err());
    assert!(stage("c").is_err());
    assert!(stage("B").is_err());
}
