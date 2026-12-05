// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::SnapshotBoundary;

#[test]
fn cold_copy_failure_remains_retryable_without_clearing_an_existing_fence() {
    let mut boundary = SnapshotBoundary::default();
    assert!(
        boundary
            .apply_memory_copy::<()>(|| anyhow::bail!("partial cold write"))
            .is_err()
    );
    boundary.require_retryable().unwrap();
    assert_eq!(boundary.apply_memory_copy(|| Ok(42)).unwrap(), 42);
    assert!(
        boundary
            .apply_memory_overlay::<()>(|| anyhow::bail!("partial claimed overlay"))
            .is_err()
    );
    let invoked = std::cell::Cell::new(false);
    assert!(
        boundary
            .apply_memory_copy(|| {
                invoked.set(true);
                Ok(())
            })
            .is_err()
    );
    assert!(!invoked.get());
}
