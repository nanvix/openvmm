// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Offline packet-I/O tests. Datagram sockets model TAP packet boundaries and
//! backpressure without creating a TAP, network namespace or virtual machine.

use super::QuiesceTimeout;
use crate::TapQueue;
use crate::VirtioNetHdr;
use crate::tap::Tap;
use futures::FutureExt;
use guestmem::GuestMemory;
use net_backend::BufferAccess;
use net_backend::Queue;
use net_backend::RxId;
use net_backend::RxOffloadSupport;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxMetadata;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use net_backend::tests::Bufs;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::timer::Instant;
use parking_lot::Mutex;
use std::future::poll_fn;
use std::io::ErrorKind;
use std::io::Write;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use test_with_tracing::test;
use zerocopy::IntoBytes;

fn queue(driver: &DefaultDriver) -> (TapQueue, UnixDatagram, Bufs) {
    let (tap, peer) = UnixDatagram::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let queue = TapQueue::new(
        driver,
        Arc::new(Mutex::new(Some(Tap::from_test_fd(tap.into())))),
        Arc::new(Mutex::new(Default::default())),
        RxOffloadSupport::default(),
        None,
    )
    .unwrap();
    let pool = Bufs::new(GuestMemory::allocate(128 * 2048));
    (queue, peer, pool)
}

fn accept_blocked_tx(queue: &mut TapQueue, pool: &mut Bufs) {
    let tap = queue.tap.as_mut().unwrap();
    let mut blocked = false;
    for _ in 0..4096 {
        match tap.write(&[0xaa; 1024]) {
            Ok(1024) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                blocked = true;
                break;
            }
            result => panic!("unexpected packet write: {result:?}"),
        }
    }
    assert!(blocked, "packet socket did not apply backpressure");
    pool.guest_memory().write_at(0, &[0x55; 64]).unwrap();
    let segments = [TxSegment {
        ty: TxSegmentType::Head(TxMetadata {
            id: TxId(7),
            segment_count: 1,
            len: 64,
            ..Default::default()
        }),
        gpa: 0,
        len: 64,
    }];
    assert_eq!(queue.tx_avail(pool, &segments).unwrap(), (false, 1));
    assert!(queue.tx.pending.is_some());
}

fn drain(peer: &UnixDatagram) {
    let mut buffer = [0; 2048];
    for _ in 0..4096 {
        match peer.recv(&mut buffer) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => return,
            result => panic!("unexpected packet read: {result:?}"),
        }
    }
    panic!("packet socket failed to drain");
}

fn verify_tx_once(queue: &mut TapQueue, peer: &UnixDatagram, pool: &mut Bufs) {
    let mut packet = [0; 2048];
    let length = peer.recv(&mut packet).unwrap();
    assert_eq!(length, size_of::<VirtioNetHdr>() + 64);
    assert_eq!(&packet[size_of::<VirtioNetHdr>()..length], &[0x55; 64]);
    assert_eq!(
        peer.recv(&mut packet).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let mut done = [TxId(0); 4];
    assert_eq!(queue.tx_poll(pool, &mut done).unwrap(), 1);
    assert_eq!(done[0].0, 7);
    assert_eq!(queue.tx_poll(pool, &mut done).unwrap(), 0);
    assert!(queue.tx.pending.is_none());
}

#[async_test]
async fn idle_and_accepted_rx_quiesce_preserve_completions(driver: DefaultDriver) {
    let (mut queue, peer, mut pool) = queue(&driver);
    assert_eq!(queue.quiesce(&mut pool).await.unwrap().rx_ready, 0);
    queue.resume().unwrap();
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2)]);
    let mut packet = VirtioNetHdr::default().as_bytes().to_vec();
    packet.extend_from_slice(&[0x11; 64]);
    peer.send(&packet).unwrap();
    poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
    assert_eq!(queue.quiesce(&mut pool).await.unwrap().rx_ready, 1);
    assert!(queue.inner.rx_free.is_empty());
    let mut ready = [RxId(0); 2];
    assert_eq!(queue.rx_poll(&mut pool, &mut ready).unwrap(), 1);
    assert_eq!(ready[0].0, 1);
    assert_eq!(queue.rx_poll(&mut pool, &mut ready).unwrap(), 0);
    assert_eq!(queue.quiesce(&mut pool).await.unwrap().rx_ready, 0);
}

#[async_test]
async fn queue_timeout_retains_pending_tx_for_rollback_and_retry(driver: DefaultDriver) {
    let (mut queue, peer, mut pool) = queue(&driver);
    accept_blocked_tx(&mut queue, &mut pool);
    let error = queue
        .quiesce_queue_until(Instant::now() + Duration::from_millis(10))
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<QuiesceTimeout>().is_some());
    assert!(queue.input_quiesced);
    assert!(queue.tx.pending.is_some());
    queue.resume().unwrap();
    drain(&peer);
    let ownership = queue.quiesce(&mut pool).await.unwrap();
    assert_eq!(ownership.tx_ready, 1);
    verify_tx_once(&mut queue, &peer, &mut pool);
    assert_eq!(queue.quiesce(&mut pool).await.unwrap().tx_ready, 0);
}

#[async_test]
async fn cancelled_queue_stop_retains_pending_tx(driver: DefaultDriver) {
    let (mut queue, peer, mut pool) = queue(&driver);
    accept_blocked_tx(&mut queue, &mut pool);
    assert!(queue.quiesce(&mut pool).now_or_never().is_none());
    assert!(queue.tx.pending.is_some());
    queue.resume().unwrap();
    drain(&peer);
    poll_fn(|cx| {
        queue.poll_pending_tx(cx);
        if queue.tx.pending.is_none() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    verify_tx_once(&mut queue, &peer, &mut pool);
}

#[async_test]
async fn fatal_tx_error_cannot_be_cleared_by_quiesce_or_resume(driver: DefaultDriver) {
    let (mut queue, peer, mut pool) = queue(&driver);
    accept_blocked_tx(&mut queue, &mut pool);
    queue.inner.rx_ready.push_back(RxId(1));
    drop(peer);
    assert!(queue.quiesce(&mut pool).await.is_err());
    assert!(queue.tx.pending.is_some());
    assert!(queue.resume().is_err());
    assert!(queue.quiesce(&mut pool).await.is_err());
    let mut done = [TxId(0); 4];
    for _ in 0..2 {
        assert!(matches!(
            queue.tx_poll(&mut pool, &mut done),
            Err(TxError::Fatal(_))
        ));
    }
    assert_eq!(queue.inner.rx_ready.len(), 1);
    assert!(queue.tx.pending.is_some());
}

// ---- P1M-1-REV (280098) review-only reproducer; not part of the PR. ----

/// The real TAP queue admits every `rx_avail` ID without deduplication. Replays
/// the endpoint calls of a failed gate (quiesce, the device's own rollback
/// resume + re-admission) followed by the boundary's second resume +
/// re-admission, then shows a third packet filling an RX buffer that was
/// already completed.
#[async_test]
async fn review_second_resume_admission_refills_a_completed_rx_buffer(driver: DefaultDriver) {
    let (mut queue, peer, mut pool) = queue(&driver);
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2)]);
    queue.quiesce(&mut pool).await.unwrap();
    queue.resume().unwrap();
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2)]);
    queue.resume().unwrap();
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2)]);
    let mut packet = VirtioNetHdr::default().as_bytes().to_vec();
    packet.extend_from_slice(&[0x11; 64]);
    for _ in 0..3 {
        peer.send(&packet).unwrap();
    }
    let mut ready = [RxId(0); 4];
    let mut completed = Vec::new();
    while completed.len() < 2 {
        poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
        let n = queue.rx_poll(&mut pool, &mut ready).unwrap();
        completed.extend(ready[..n].iter().map(|id| id.0));
    }
    let still_free: Vec<u32> = queue.inner.rx_free.iter().map(|id| id.0).collect();
    eprintln!("REVIEW TAP completions {completed:?}; RX IDs still admitted {still_free:?}");
    assert_eq!(completed[..2], [1, 2]);
    assert!(
        still_free.is_empty() && completed.len() == 2,
        "TAP queue still admits completed RX buffers {still_free:?} (completions {completed:?})"
    );
}

#[async_test]
async fn repeated_rx_admission_preserves_ready_buffers_and_allows_reuse(driver: DefaultDriver) {
    let (mut queue, peer, mut pool) = queue(&driver);
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2)]);
    let mut packet = VirtioNetHdr::default().as_bytes().to_vec();
    packet.extend_from_slice(&[0x11; 64]);
    peer.send(&packet).unwrap();
    poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
    queue.rx_avail(&mut pool, &[RxId(1), RxId(2), RxId(2)]);
    let mut ready = [RxId(0); 4];
    assert_eq!(queue.rx_poll(&mut pool, &mut ready).unwrap(), 1);
    assert_eq!(ready[0].0, 1);

    queue.rx_avail(&mut pool, &[RxId(1)]);
    peer.send(&packet).unwrap();
    peer.send(&packet).unwrap();
    poll_fn(|cx| queue.poll_ready(cx, &mut pool)).await;
    assert_eq!(queue.rx_poll(&mut pool, &mut ready).unwrap(), 2);
    assert_eq!([ready[0].0, ready[1].0], [2, 1]);
    assert!(queue.inner.rx_free.is_empty());
    assert!(queue.inner.rx_ready.is_empty());
}
