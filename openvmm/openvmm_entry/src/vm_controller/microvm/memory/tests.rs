// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use futures::StreamExt;
use membacking::FileMappingMode;
use membacking::GuestMemoryBuilder;
use membacking::GuestMemoryManager;
use membacking::RamBackingRequest;
use memory_range::MemoryRange;
use openvmm_helpers::snapshot::microvm::SnapshotMemoryRange;
use openvmm_helpers::snapshot::microvm::canonical_microvm_memory_ranges;
use pal_async::DefaultPool;
use std::fs::File;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use test_with_tracing::test;

const PAGE: u64 = 4096;

async fn memory_manager(file: &File, size: u64, mode: FileMappingMode) -> GuestMemoryManager {
    let ranges = canonical_microvm_memory_ranges(size)
        .unwrap()
        .into_iter()
        .map(|range| MemoryRange::new(range.gpa_start..range.gpa_start + range.length))
        .collect::<Vec<_>>();
    let end = ranges.last().unwrap().end();
    let mappable = match mode {
        FileMappingMode::Shared => sparse_mmap::new_mappable_from_file(file, true, false).unwrap(),
        FileMappingMode::CopyOnWrite => {
            sparse_mmap::new_mappable_from_file_copy_on_write(file).unwrap()
        }
    };
    GuestMemoryBuilder::new()
        .add_backing(
            RamBackingRequest::new(ranges)
                .existing_mappable(mappable.into())
                .file_mapping_mode(mode),
        )
        .build(end)
        .await
        .unwrap()
}

fn write_bytes(file: &File, offset: u64, bytes: &[u8]) {
    let mut file = file;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(bytes).unwrap();
}

fn read_bytes(file: &File, offset: u64, length: usize) -> Vec<u8> {
    let mut file = file;
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut bytes = vec![0; length];
    file.read_exact(&mut bytes).unwrap();
    bytes
}

async fn serve_reads(
    mut requests: mesh::Receiver<VmRpc>,
    mut read: impl FnMut(u64, &mut [u8]),
) -> Vec<(u64, usize)> {
    let mut reads = Vec::new();
    while let Some(request) = requests.next().await {
        let VmRpc::ReadMemory(rpc) = request else {
            panic!("export must use only ReadMemory");
        };
        let (gpa, length) = *rpc.input();
        assert!(length <= CHUNK_SIZE);
        assert!(gpa.is_multiple_of(PAGE));
        assert!((length as u64).is_multiple_of(PAGE));
        assert!(!(3 << 30..4 << 30).contains(&gpa), "read in the MMIO gap");
        reads.push((gpa, length));
        let mut bytes = vec![0; length];
        read(gpa, &mut bytes);
        rpc.complete(Ok(bytes));
    }
    reads
}

#[test]
fn worker_export_includes_cow_writes_and_unchanged_base() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let size = 2 * CHUNK_SIZE as u64 + PAGE;
        let parent = tempfile::tempfile_in(directory.path()).unwrap();
        let oracle = tempfile::tempfile_in(directory.path()).unwrap();
        parent.set_len(size).unwrap();
        oracle.set_len(size).unwrap();
        for (offset, bytes) in [
            (0, vec![0x51; 16]),
            (0x30000, vec![0x43; PAGE as usize]),
            (0xa0000, vec![0x82; 0x60000]),
            (size - 1, vec![0x64]),
        ] {
            write_bytes(&parent, offset, &bytes);
            write_bytes(&oracle, offset, &bytes);
        }
        let original = read_bytes(&parent, 0, size as usize);
        let restored = memory_manager(&parent, size, FileMappingMode::CopyOnWrite).await;
        let cold = memory_manager(&oracle, size, FileMappingMode::Shared).await;
        let guest = restored.client().guest_memory().await.unwrap();
        let cold_guest = cold.client().guest_memory().await.unwrap();
        for (gpa, bytes) in [
            (0x30000, vec![0x17, 0x23, 0x45, 0x67]),
            (0xe0000, vec![0x94; 32]),
            (CHUNK_SIZE as u64 - 17, vec![0xa5; 34]),
            (2 * CHUNK_SIZE as u64, vec![0xc6; PAGE as usize]),
            (size - 1, vec![0xf7]),
        ] {
            guest.write_at(gpa, &bytes).unwrap();
            cold_guest.write_at(gpa, &bytes).unwrap();
        }
        let (vm_rpc, requests) = mesh::channel();
        let (export, reads) = futures::join!(
            async {
                let result = export_worker_memory(
                    directory.path(),
                    size,
                    &vm_rpc,
                    SnapshotMemoryExportCli::M1,
                )
                .await;
                drop(vm_rpc);
                result
            },
            serve_reads(requests, |gpa, bytes| guest.read_at(gpa, bytes).unwrap()),
        );
        let export = export.unwrap();
        assert_eq!(export.as_file().metadata().unwrap().len(), size);
        assert_eq!(reads.len(), 3);
        assert!(
            export
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".openvmm-microvm-memory-")
        );
        assert_eq!(
            read_bytes(export.as_file(), 0, size as usize),
            read_bytes(&oracle, 0, size as usize)
        );
        assert_eq!(read_bytes(&parent, 0, size as usize), original);
    });
}

#[test]
fn worker_export_keeps_reserved_low_ram_and_packed_high_offsets() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let low_end = 3 << 30;
        let high_start = 4 << 30;
        let size = low_end + 2 * PAGE;
        let parent = tempfile::tempfile_in(directory.path()).unwrap();
        let oracle = tempfile::tempfile_in(directory.path()).unwrap();
        parent.set_len(size).unwrap();
        oracle.set_len(size).unwrap();
        let restored = memory_manager(&parent, size, FileMappingMode::CopyOnWrite).await;
        let cold = memory_manager(&oracle, size, FileMappingMode::Shared).await;
        let guest = restored.client().guest_memory().await.unwrap();
        let cold_guest = cold.client().guest_memory().await.unwrap();
        for (gpa, value) in [
            (low_end - 1, 0x41),
            (high_start, 0x52),
            (high_start + 2 * PAGE - 1, 0x63),
        ] {
            guest.write_at(gpa, &[value]).unwrap();
            cold_guest.write_at(gpa, &[value]).unwrap();
        }
        let mut ranges = canonical_microvm_memory_ranges(size).unwrap();
        // Exercise the real range walker at both sides of the split without
        // reading three GiB of zero low RAM in a unit test.
        ranges[0] = SnapshotMemoryRange {
            gpa_start: ranges[0].length - CHUNK_SIZE as u64,
            file_offset: ranges[0].length - CHUNK_SIZE as u64,
            length: CHUNK_SIZE as u64,
        };
        let export = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        openvmm_helpers::snapshot::fs::initialize_snapshot_memory_backing_file(
            export.as_file(),
            size,
        )
        .unwrap();
        let (vm_rpc, requests) = mesh::channel();
        let (result, reads) = futures::join!(
            async {
                let result =
                    export_ranges(export.as_file(), &ranges, &vm_rpc, &FileExportIo::default())
                        .await;
                drop(vm_rpc);
                result
            },
            serve_reads(requests, |gpa, bytes| guest.read_at(gpa, bytes).unwrap()),
        );
        result.unwrap();
        assert_eq!(
            reads,
            [
                (low_end - CHUNK_SIZE as u64, CHUNK_SIZE),
                (high_start, 2 * PAGE as usize)
            ]
        );
        for range in &ranges {
            assert_eq!(
                read_bytes(export.as_file(), range.file_offset, range.length as usize),
                read_bytes(&oracle, range.file_offset, range.length as usize)
            );
        }
        assert_eq!(export.as_file().metadata().unwrap().len(), size);
        assert_eq!(read_bytes(export.as_file(), low_end, 1), [0x52]);
        assert_eq!(read_bytes(export.as_file(), size - 1, 1), [0x63]);
        assert_eq!(read_bytes(&parent, low_end - 1, 1), [0]);
        assert_eq!(read_bytes(&parent, low_end, 1), [0]);
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportFault {
    None,
    Rpc,
    ShortReply,
    LostWorker,
    Write,
    Sync,
}

struct TestIo {
    fault: ExportFault,
    writes: std::cell::RefCell<Vec<(u64, usize)>>,
    syncs: std::cell::Cell<usize>,
}

impl TestIo {
    fn new(fault: ExportFault) -> Self {
        Self {
            fault,
            writes: Default::default(),
            syncs: Default::default(),
        }
    }
}

impl ExportIo for TestIo {
    fn write_all_at(&self, file: &File, data: &[u8], offset: u64) -> io::Result<()> {
        self.writes.borrow_mut().push((offset, data.len()));
        if self.fault == ExportFault::Write {
            return Err(io::Error::other("injected export write failure"));
        }
        FileExportIo::default().write_all_at(file, data, offset)
    }

    fn sync_all(&self, file: &File) -> io::Result<()> {
        self.syncs.set(self.syncs.get() + 1);
        if self.fault == ExportFault::Sync {
            return Err(io::Error::other("injected export sync failure"));
        }
        FileExportIo::default().sync_all(file)
    }
}

#[test]
fn worker_export_zero_chunks_remain_sparse() {
    DefaultPool::run_with(|_| async {
        for first_byte in [0, 0x51] {
            let directory = tempfile::tempdir().unwrap();
            let size = 3 * CHUNK_SIZE as u64 + PAGE;
            let (vm_rpc, requests) = mesh::channel();
            let io = TestIo::new(ExportFault::None);
            let (result, _) = futures::join!(
                async {
                    let result =
                        export_worker_memory_with_io(directory.path(), size, &vm_rpc, &io).await;
                    drop(vm_rpc);
                    result
                },
                serve_reads(requests, |gpa, bytes| if gpa == 0 {
                    bytes[0] = first_byte
                }),
            );
            let export = result.unwrap();
            assert_eq!(export.as_file().metadata().unwrap().len(), size);
            assert_eq!(read_bytes(export.as_file(), size - 1, 1), [0]);
            assert_eq!(
                *io.writes.borrow(),
                if first_byte == 0 {
                    vec![]
                } else {
                    vec![(0, ZERO_PAGE_SIZE)]
                }
            );
            assert_eq!(io.syncs.get(), 1);
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                let allocated = export.as_file().metadata().unwrap().blocks() * 512;
                assert!(allocated < size - CHUNK_SIZE as u64);
                if first_byte == 0 {
                    assert_eq!(allocated, 0);
                }
            }
        }
    });
}

#[test]
fn zero_scan_checks_every_word_and_tail_byte() {
    for length in [0, 1, 7, 8, 9, ZERO_PAGE_SIZE, ZERO_PAGE_SIZE + 7] {
        let mut bytes = vec![0; length + 1];
        assert!(is_zero(&bytes[1..]));
        for index in 1..=length {
            bytes[index] = 0x80;
            assert!(!is_zero(&bytes[1..]), "length={length}, index={index}");
            bytes[index] = 0;
        }
    }
}

#[test]
fn sparse_page_writes_are_independent_of_read_chunking() {
    let directory = tempfile::tempdir().unwrap();
    let size = CHUNK_SIZE + 3 * ZERO_PAGE_SIZE;
    let mut expected = vec![0; size];
    for offset in [
        0,
        ZERO_PAGE_SIZE - 1,
        2 * ZERO_PAGE_SIZE,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        size - 1,
    ] {
        expected[offset] = 0xa5;
    }
    for chunk in [ZERO_PAGE_SIZE, 1024 * 1024, CHUNK_SIZE] {
        let file = tempfile::tempfile_in(directory.path()).unwrap();
        file.set_len(size as u64).unwrap();
        let io = TestIo::new(ExportFault::None);
        for (index, bytes) in expected.chunks(chunk).enumerate() {
            write_nonzero_pages(&file, bytes, (index * chunk) as u64, &io).unwrap();
        }
        assert_eq!(read_bytes(&file, 0, size), expected);
        assert_eq!(
            io.writes
                .borrow()
                .iter()
                .map(|(_, length)| length)
                .sum::<usize>(),
            5 * ZERO_PAGE_SIZE
        );
    }
}

#[test]
fn worker_export_failure_removes_owned_file() {
    DefaultPool::run_with(|_| async {
        for fault in [
            ExportFault::Rpc,
            ExportFault::ShortReply,
            ExportFault::LostWorker,
            ExportFault::Write,
            ExportFault::Sync,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (vm_rpc, mut requests) = mesh::channel();
            let io = TestIo::new(fault);
            let (result, ()) = futures::join!(
                async {
                    let result = export_worker_memory_with_io(
                        directory.path(),
                        2 * CHUNK_SIZE as u64 + PAGE,
                        &vm_rpc,
                        &io,
                    )
                    .await;
                    drop(vm_rpc);
                    result
                },
                async {
                    let mut count = 0;
                    while let Some(request) = requests.next().await {
                        let VmRpc::ReadMemory(rpc) = request else {
                            panic!("unexpected export RPC");
                        };
                        let (_, length) = *rpc.input();
                        if count == 1 {
                            match fault {
                                ExportFault::Rpc => {
                                    rpc.complete(Err(mesh::error::RemoteError::new(
                                        anyhow::anyhow!("injected ReadMemory failure"),
                                    )));
                                    continue;
                                }
                                ExportFault::ShortReply => {
                                    rpc.complete(Ok(vec![0; length - 1]));
                                    continue;
                                }
                                ExportFault::LostWorker => {
                                    drop(rpc);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        rpc.complete(Ok(vec![0xa5; length]));
                        count += 1;
                    }
                },
            );
            let error = format!("{:#}", result.unwrap_err());
            assert!(
                error.contains("GPA") && error.contains("file offset"),
                "{error}"
            );
            assert!(!directory.path().join("B").exists());
            assert_eq!(
                fs_err::read_dir(directory.path()).unwrap().count(),
                0,
                "{error}"
            );
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
fn partial_m2_failure_cannot_leave_bytes_in_m1_zero_holes() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let length = 4 * PAGE;
        let (send, mut receive) = mesh::channel();
        let (export, ()) = futures::join!(
            async {
                let result = export_worker_memory(
                    directory.path(),
                    length,
                    &send,
                    SnapshotMemoryExportCli::Auto,
                )
                .await;
                drop(send);
                result
            },
            async {
                let VmRpc::ExportMemory(rpc) = receive.next().await.unwrap() else {
                    panic!("expected worker-local export first");
                };
                let (request, response) = rpc.split();
                FileExportIo::default()
                    .write_all_at(&request.file, &[0xa5; 16384], 0)
                    .unwrap();
                drop(request);
                response.complete(Err(mesh::error::RemoteError::new(anyhow::anyhow!(
                    "pagemap became unavailable after the base copy"
                ))));
                while let Some(message) = receive.next().await {
                    let VmRpc::ReadMemory(rpc) = message else {
                        panic!("expected portable fallback");
                    };
                    let (_, count) = *rpc.input();
                    let mut bytes = vec![0; count];
                    bytes[count - 1] = 0x5b;
                    rpc.complete(Ok(bytes));
                }
            },
        );
        let export = export.unwrap();
        let mut expected = vec![0; length as usize];
        expected[length as usize - 1] = 0x5b;
        assert_eq!(read_bytes(export.as_file(), 0, expected.len()), expected);
        assert_eq!(fs_err::read_dir(directory.path()).unwrap().count(), 1);
        drop(export);
        assert_eq!(fs_err::read_dir(directory.path()).unwrap().count(), 0);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn verification_compares_m2_with_m1_and_refuses_a_mismatch() {
    DefaultPool::run_with(|_| async {
        for mismatch in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let (send, mut receive) = mesh::channel();
            let (result, ()) = futures::join!(
                async {
                    let result = export_worker_memory(
                        directory.path(),
                        PAGE,
                        &send,
                        SnapshotMemoryExportCli::Verify,
                    )
                    .await;
                    drop(send);
                    result
                },
                async {
                    let VmRpc::ExportMemory(rpc) = receive.next().await.unwrap() else {
                        panic!("expected M2");
                    };
                    let (request, response) = rpc.split();
                    if mismatch {
                        FileExportIo::default()
                            .write_all_at(&request.file, &[1], 0)
                            .unwrap();
                    }
                    request.file.sync_all().unwrap();
                    response.complete(Ok(openvmm_defs::rpc::MemoryExportStats::default()));
                    while let Some(message) = receive.next().await {
                        let VmRpc::ReadMemory(rpc) = message else {
                            panic!("expected M1 verification");
                        };
                        let (_, count) = *rpc.input();
                        rpc.complete(Ok(vec![0; count]));
                    }
                },
            );
            if mismatch {
                assert!(format!("{:#}", result.unwrap_err()).contains("differs from M1"));
            } else {
                drop(result.unwrap());
            }
            assert_eq!(fs_err::read_dir(directory.path()).unwrap().count(), 0);
        }
    });
}

#[test]
fn worker_export_rejects_unaligned_and_overflowing_layouts() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let (vm_rpc, requests) = mesh::channel();
        drop(requests);
        for size in [0, 1, PAGE + 1, u64::MAX] {
            assert!(
                export_worker_memory(directory.path(), size, &vm_rpc, SnapshotMemoryExportCli::M1)
                    .await
                    .is_err()
            );
            assert_eq!(fs_err::read_dir(directory.path()).unwrap().count(), 0);
        }
        let file = tempfile::tempfile_in(directory.path()).unwrap();
        file.set_len(PAGE).unwrap();
        for range in [
            SnapshotMemoryRange {
                gpa_start: u64::MAX - PAGE + 1,
                length: 2 * PAGE,
                file_offset: 0,
            },
            SnapshotMemoryRange {
                gpa_start: 0,
                length: 2 * PAGE,
                file_offset: u64::MAX - PAGE + 1,
            },
            SnapshotMemoryRange {
                gpa_start: 0,
                length: 2 * PAGE,
                file_offset: 0,
            },
            SnapshotMemoryRange {
                gpa_start: 1,
                length: PAGE,
                file_offset: 0,
            },
        ] {
            let error = format!(
                "{:#}",
                export_ranges(&file, &[range], &vm_rpc, &FileExportIo::default())
                    .await
                    .unwrap_err()
            );
            assert!(
                error.contains("GPA") && error.contains("file offset"),
                "{error}"
            );
            assert!(!error.contains("failed to read"), "{error}");
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "ReadMemory export throughput spike; run serially on a measured host in release mode"]
fn worker_export_cost_spike() {
    use std::os::unix::fs::MetadataExt;

    DefaultPool::run_with(|_| async {
        for size in [128 << 20, 1 << 30, 4_u64 << 30] {
            for pattern in ["zero", "dense"] {
                let directory = tempfile::tempdir().unwrap();
                let parent = tempfile::tempfile_in(directory.path()).unwrap();
                parent.set_len(size).unwrap();
                let manager = memory_manager(&parent, size, FileMappingMode::CopyOnWrite).await;
                let guest = manager.client().guest_memory().await.unwrap();
                if pattern == "dense" {
                    let bytes = vec![0xa5; CHUNK_SIZE];
                    for range in canonical_microvm_memory_ranges(size).unwrap() {
                        let mut offset = 0;
                        while offset < range.length {
                            let length = (range.length - offset).min(CHUNK_SIZE as u64) as usize;
                            guest
                                .write_at(range.gpa_start + offset, &bytes[..length])
                                .unwrap();
                            offset += length as u64;
                        }
                    }
                }
                for sample in 1..=3 {
                    let (vm_rpc, requests) = mesh::channel();
                    let worker_memory = guest.clone();
                    let worker = std::thread::spawn(move || {
                        futures::executor::block_on(serve_reads(requests, |gpa, bytes| {
                            worker_memory.read_at(gpa, bytes).unwrap()
                        }))
                    });
                    let start = std::time::Instant::now();
                    let export = export_worker_memory(
                        directory.path(),
                        size,
                        &vm_rpc,
                        SnapshotMemoryExportCli::M1,
                    )
                    .await
                    .unwrap();
                    let duration = start.elapsed();
                    drop(vm_rpc);
                    let reads = worker.join().unwrap();
                    println!(
                        "ReadMemory-worker-thread size_mib={} pattern={pattern} sample={sample} export_ms={:.3} mib_per_s={:.1} allocated_bytes={} reads={}",
                        size >> 20,
                        duration.as_secs_f64() * 1000.0,
                        (size >> 20) as f64 / duration.as_secs_f64(),
                        export.as_file().metadata().unwrap().blocks() * 512,
                        reads.len()
                    );
                }
            }
        }
    });
}
