// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Input quiesce tests: a quiesce requested before the queues start is latched,
//! the guest's reset of the device keeps it, and quiesce drains the TX work
//! that the endpoint already accepted.

use super::TestHarness;
use crate::InputQuiesceError;
use futures::FutureExt;
use net_backend::TxId;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use virtio::VirtioDevice;

#[async_test]
async fn input_quiesce_latches_before_queue_start(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    harness.device.quiesce_input().await.unwrap();

    let mut handle = harness.enable_and_get_handle().await;
    handle.wait_for_quiesce().await;

    harness.device.resume_input().await.unwrap();
}

/// A guest that resets the device while input is quiesced, as a snapshot
/// boundary or a gated restore quiesces it, and starts its queues again gets
/// endpoint queues that are quiesced too, until input resumes.
#[async_test]
async fn input_quiesce_survives_guest_reset(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.device.quiesce_input().await.unwrap();
    handle.wait_for_quiesce().await;

    // The guest's reset, as the transport makes it when the guest writes 0
    // to the device status.
    harness.disable().await;
    harness.reset_rings();
    let mut handle = harness.enable_and_get_handle().await;
    handle.wait_for_quiesce().await;

    harness.device.resume_input().await.unwrap();
}

#[async_test]
async fn snapshot_drains_accepted_pending_tx_exactly_once(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    handle.tx_avail_behavior.lock().sync = false;

    harness.post_tx_and_signal(0, 64);
    handle.wait_for_tx_avail().await;
    handle.tx_completions.lock().push_back(vec![TxId(0)]);

    harness.device.quiesce_input().await.unwrap();
    let rx_state = harness.device.stop_queue(0).await.unwrap();
    let tx_state = harness.device.stop_queue(1).await.unwrap();
    assert_eq!(rx_state.avail_index, rx_state.used_index);
    assert_eq!(tx_state.avail_index, tx_state.used_index);
    harness.device.save_device().unwrap().unwrap();
    assert!(handle.tx_completions.lock().is_empty());
}

#[async_test]
async fn interrupted_quiesce_restores_rx_tx_ownership_and_retries(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    handle.tx_avail_behavior.lock().sync = false;
    harness.post_rx_buffer_and_signal(0, 256);
    harness.post_rx_buffer_and_signal(1, 256);
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;
    harness.post_tx_and_signal(0, 64);
    handle.wait_for_tx_avail().await;

    harness.device.coordinator.stop().await;
    for worker in &mut harness.device.coordinator.state_mut().unwrap().workers {
        worker.stop().await;
    }
    handle.inject_rx_packet(&[0x11; 64]);
    handle.tx_completions.lock().push_back(vec![TxId(0)]);
    *handle.ext.fail_next_quiesce.lock() = true;

    let error = harness.device.quiesce_input().await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<InputQuiesceError>(),
        Some(InputQuiesceError::RolledBack(_))
    ));
    assert!(!harness.device.lifecycle.input_quiesced);
    assert_eq!(harness.wait_for_used().await, (0, 0));
    assert_eq!(harness.wait_for_rx_used().await.0, 0);
    assert_eq!(handle.rx_pending.lock().len(), 1);
    assert_eq!(handle.rx_pending.lock()[0].0, 1);

    handle.inject_rx_packet(&[0x22; 64]);
    assert_eq!(harness.wait_for_rx_used().await.0, 1);
    harness.post_tx_and_signal(2, 64);
    handle.wait_for_tx_avail().await;
    handle.complete_tx(vec![TxId(2)]);
    assert_eq!(harness.wait_for_used().await, (2, 0));

    harness.device.quiesce_input().await.unwrap();
    assert!(harness.try_read_tx_used().is_none());
    assert!(harness.try_read_rx_used().is_none());
    let rx = harness.device.stop_queue(0).await.unwrap();
    let tx = harness.device.stop_queue(1).await.unwrap();
    assert_eq!(rx.avail_index, rx.used_index);
    assert_eq!(tx.avail_index, tx.used_index);
    harness.device.save_device().unwrap().unwrap();
}

#[async_test]
async fn blocked_quiesce_has_a_deadline_and_rolls_back(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let handle = harness.enable_and_get_handle().await;
    *handle.ext.block_next_quiesce.lock() = true;
    let error = harness.device.quiesce_input().await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<InputQuiesceError>(),
        Some(InputQuiesceError::RolledBack(_))
    ));
    assert!(format!("{error:#}").contains("quiesce timed out"));
    harness.device.quiesce_input().await.unwrap();
    harness.device.resume_input().await.unwrap();
    harness.post_tx_and_signal(0, 64);
    assert_eq!(harness.wait_for_used().await, (0, 0));
}

#[async_test]
async fn terminal_quiesce_failure_keeps_workers_stopped(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let handle = harness.enable_and_get_handle().await;
    *handle.ext.fail_next_quiesce.lock() = true;
    *handle.ext.fail_resume.lock() = true;
    let error = harness.device.quiesce_input().await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<InputQuiesceError>(),
        Some(InputQuiesceError::Terminal { .. })
    ));
    assert!(harness.device.lifecycle.input_quiesced);
    assert!(!harness.device.coordinator.is_running());
    assert!(
        harness
            .device
            .coordinator
            .state()
            .unwrap()
            .workers
            .iter()
            .all(|worker| !worker.is_running())
    );
    assert!(harness.device.resume_input().await.is_err());
    assert!(harness.device.quiesce_input().await.is_err());
    assert!(harness.device.save_device().is_err());
}

#[async_test]
async fn cancelled_device_quiesce_can_resume_without_losing_ownership(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let handle = harness.enable_and_get_handle().await;
    *handle.ext.block_next_quiesce.lock() = true;
    assert!(harness.device.quiesce_input().now_or_never().is_none());
    harness.device.resume_input().await.unwrap();
    harness.post_tx_and_signal(0, 64);
    assert_eq!(harness.wait_for_used().await, (0, 0));
    harness.device.quiesce_input().await.unwrap();
    harness.device.resume_input().await.unwrap();
}

#[async_test]
async fn lost_active_coordinator_is_a_terminal_quiesce_failure(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let _handle = harness.enable_and_get_handle().await;
    harness.device.coordinator.stop().await;
    for worker in &mut harness.device.coordinator.state_mut().unwrap().workers {
        worker.stop().await;
    }
    harness.device.coordinator.remove();
    let error = harness.device.quiesce_input().await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<InputQuiesceError>(),
        Some(InputQuiesceError::Terminal { .. })
    ));
    assert!(harness.device.resume_input().await.is_err());
    assert!(harness.device.save_device().is_err());
}

// ---- P1M-1-REV (280098) review-only reproducers; not part of the PR. ----

/// The microVM snapshot boundary answers a failed input gate by resuming the
/// input of every unit (`StateUnits::resume_input_after_save`, called from
/// `establish_snapshot_boundary` in `openvmm_core/src/worker/dispatch/microvm.rs`),
/// including this device, whose `quiesce_input` already rolled itself back.
#[async_test]
async fn review_rolled_back_gate_then_boundary_resume_admits_rx_once(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(0, 256);
    harness.post_rx_buffer_and_signal(1, 256);
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;
    *handle.ext.fail_next_quiesce.lock() = true;

    let error = harness.device.quiesce_input().await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<InputQuiesceError>(),
        Some(InputQuiesceError::RolledBack(_))
    ));
    let after_rollback: Vec<u32> = handle.rx_pending.lock().iter().map(|id| id.0).collect();
    harness.device.resume_input().await.unwrap();
    let after_boundary_resume: Vec<u32> = handle.rx_pending.lock().iter().map(|id| id.0).collect();
    eprintln!(
        "REVIEW endpoint RX admission: after device rollback {after_rollback:?}, after boundary resume {after_boundary_resume:?}"
    );
    assert_eq!(after_rollback, [0, 1]);
    assert_eq!(
        after_boundary_resume,
        [0, 1],
        "each device-owned RX descriptor must be admitted to the endpoint exactly once"
    );
}

/// The extra admission outlives the descriptors: once the guest has both
/// device-owned RX buffers back, the endpoint still holds their IDs and can
/// fill them again. With the TAP endpoint that is `BufferAccess::capacity` on a
/// vacant `VirtioWorkPool` slot (`expect("invalid buffer index")`), which
/// aborts the VMM under `panic = 'abort'`.
#[async_test]
async fn review_completed_rx_descriptors_stay_admitted_after_boundary_resume(
    driver: DefaultDriver,
) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(0, 256);
    harness.post_rx_buffer_and_signal(1, 256);
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;
    *handle.ext.fail_next_quiesce.lock() = true;
    harness.device.quiesce_input().await.unwrap_err();
    harness.device.resume_input().await.unwrap();

    handle.inject_rx_packet(&[0x11; 64]);
    assert_eq!(harness.wait_for_rx_used().await.0, 0);
    handle.inject_rx_packet(&[0x22; 64]);
    assert_eq!(harness.wait_for_rx_used().await.0, 1);
    let stale: Vec<u32> = handle.rx_pending.lock().iter().map(|id| id.0).collect();
    eprintln!("REVIEW endpoint-held RX IDs after both descriptors completed: {stale:?}");
    assert!(
        stale.is_empty(),
        "endpoint still holds completed RX descriptors {stale:?}"
    );
}

/// Control: the same failed gate without the boundary's resume admits each RX
/// descriptor once, so the duplicate comes from the second resume.
#[async_test]
async fn review_control_rolled_back_gate_alone_admits_rx_once(driver: DefaultDriver) {
    let mut harness = TestHarness::new_save_restore(&driver);
    let mut handle = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(0, 256);
    harness.post_rx_buffer_and_signal(1, 256);
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;
    *handle.ext.fail_next_quiesce.lock() = true;
    harness.device.quiesce_input().await.unwrap_err();
    let pending: Vec<u32> = handle.rx_pending.lock().iter().map(|id| id.0).collect();
    assert_eq!(pending, [0, 1]);
}
