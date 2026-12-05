// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: Test-owned mappings/descriptors, initialized syscall outputs, and
// an async-signal-safe child that exits without accessing inherited Rust state.
#![expect(unsafe_code)]

use super::*;
use crate::GuestMemoryBuilder;
use crate::GuestMemoryManager;
use crate::RamBackingRequest;
use pal_async::DefaultPool;
use test_with_tracing::test;

async fn memory(length: u64) -> (GuestMemoryManager, GuestMemory, File) {
    let manager = GuestMemoryBuilder::new()
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..length)]).snapshot_memfd())
        .build(length)
        .await
        .unwrap();
    let file = manager.snapshot_memfd_file().unwrap();
    let guest = manager.client().guest_memory().await.unwrap();
    (manager, guest, file)
}

#[test]
fn snapshot_memfd_is_shared_sealed_and_not_exportable() {
    DefaultPool::run_with(|_| async {
        let (manager, guest, file) = memory(8 << 20).await;
        assert!(manager.shared_memory_backing().is_none());
        assert!(guest.sharing().is_none());
        assert!(file.set_len(4096).is_err());
        assert!(file.set_len(16 << 20).is_err());
        guest.fill_at(0, 0x51, 4096).unwrap();
        let mut bytes = [0; 4096];
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes, [0x51; 4096]);
        file.write_all_at(&[0x72; 4096], 4096).unwrap();
        guest.read_at(4096, &mut bytes).unwrap();
        assert_eq!(bytes, [0x72; 4096]);
        let output = tempfile::NamedTempFile::new().unwrap();
        output.as_file().set_len(8 << 20).unwrap();
        let copy = MemfdMemoryCopy::new(file, output.reopen().unwrap()).unwrap();
        copy.validate_mapping(&guest, &[(MemoryRange::new(0..8 << 20), 0)])
            .unwrap();
    });
}

#[test]
fn cold_copy_retries_from_zero_after_partial_writes() {
    DefaultPool::run_with(|_| async {
        let length = 8 << 20;
        let (_manager, guest, source) = memory(length).await;
        let destination = tempfile::NamedTempFile::new().unwrap();
        destination.as_file().set_len(length).unwrap();
        let before = destination.as_file().metadata().unwrap();
        let copy = MemfdMemoryCopy::new(source, destination.reopen().unwrap()).unwrap();
        let ranges = [(MemoryRange::new(0..length), 0)];
        guest.fill_at(0, 0x53, 4096).unwrap();
        guest.fill_at(length - PAGE_SIZE, 0x71, 4096).unwrap();
        assert!(
            copy.copy(&guest, &ranges, &mut || anyhow::bail!("partial copy"))
                .is_err()
        );
        let mut page = [0; 4096];
        destination.as_file().read_exact_at(&mut page, 0).unwrap();
        assert_eq!(page, [0x53; 4096]);
        destination
            .as_file()
            .read_exact_at(&mut page, length - PAGE_SIZE)
            .unwrap();
        assert_eq!(page, [0; 4096]);
        guest.fill_at(0, 0, 4096).unwrap();
        guest.fill_at(0x3000, 0x65, 4096).unwrap();
        let stats = copy.copy(&guest, &ranges, &mut || Ok(())).unwrap();
        assert_eq!(stats.written_bytes, 8192);
        assert!(stats.zero_pages > 0);
        let after = destination.as_file().metadata().unwrap();
        assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
        assert_eq!(after.blocks() * 512, 8192);
        let mut actual = vec![0; length as usize];
        let mut expected = vec![0; length as usize];
        destination.as_file().read_exact_at(&mut actual, 0).unwrap();
        guest.read_at(0, &mut expected).unwrap();
        assert_eq!(actual, expected);
    });
}

#[test]
fn cold_copy_refuses_alias_and_unsealed_source() {
    let file = tempfile::tempfile().unwrap();
    file.set_len(4096).unwrap();
    file.write_all_at(&[0x73; 4096], 0).unwrap();
    assert!(copy_contents(&file, &file, &mut || Ok(())).is_err());
    let mut actual = [0; 4096];
    file.read_exact_at(&mut actual, 0).unwrap();
    assert_eq!(actual, [0x73; 4096]);
    let destination = tempfile::tempfile().unwrap();
    destination.set_len(4096).unwrap();
    assert!(MemfdMemoryCopy::new(file, destination).is_err());
}

#[test]
fn snapshot_memfd_is_excluded_from_fork() {
    DefaultPool::run_with(|_| async {
        let (_manager, guest, _file) = memory(4096).await;
        guest.fill_at(0, 0x63, 4096).unwrap();
        let (mapping, _) = guest.full_mapping().unwrap();
        // SAFETY: the child performs only async-signal-safe syscalls.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                let mut resident = 0;
                let result = libc::mincore(mapping.cast(), 4096, &mut resident);
                libc::_exit(if result == -1 { 0 } else { 1 });
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0);
        }
        assert_eq!(guest.read_plain::<u8>(0).unwrap(), 0x63);
    });
}

fn mapping_swap_kib(guest: &GuestMemory) -> u64 {
    let (mapping, _) = guest.full_mapping().unwrap();
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let header = format!("{:x}-", mapping.addr());
    let vma = smaps.split(&header).nth(1).expect("original RAM VMA");
    vma.lines()
        .find(|line| line.starts_with("Swap:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn cold_copy_reads_swapped_shmem_when_swap_is_configured() {
    if std::fs::read_to_string("/proc/swaps")
        .unwrap()
        .lines()
        .skip(1)
        .all(|s| s.trim().is_empty())
    {
        return;
    }
    DefaultPool::run_with(|_| async {
        let (_manager, guest, source) = memory(8 << 20).await;
        guest.fill_at(0, 0x7d, 1 << 20).unwrap();
        let (mapping, _) = guest.full_mapping().unwrap();
        for _ in 0..100 {
            // SAFETY: the stopped test mapping covers the advised range.
            let result = unsafe { libc::madvise(mapping.cast(), 1 << 20, libc::MADV_PAGEOUT) };
            assert_eq!(
                result,
                0,
                "MADV_PAGEOUT failed: {}",
                io::Error::last_os_error()
            );
            if mapping_swap_kib(&guest) > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            mapping_swap_kib(&guest) > 0,
            "configured swap did not establish nonresident shmem"
        );
        let destination = tempfile::NamedTempFile::new().unwrap();
        let stats = copy_contents(&source, destination.as_file(), &mut || Ok(())).unwrap();
        assert_eq!(stats.written_bytes, 1 << 20);
        let mut bytes = vec![0; 1 << 20];
        destination.as_file().read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes, vec![0x7d; 1 << 20]);
    });
}

#[repr(C)]
struct CacheRange {
    offset: u64,
    length: u64,
}
#[repr(C)]
#[derive(Default)]
struct CacheStat {
    resident: u64,
    dirty: u64,
    writeback: u64,
    evicted: u64,
    recent: u64,
}

#[test]
fn fd_copy_reads_nonresident_regular_file() {
    let source = tempfile::tempfile().unwrap();
    source.write_all_at(&vec![0x69; 1 << 20], 0).unwrap();
    source.sync_all().unwrap();
    // SAFETY: descriptor, range and initialized cachestat output remain live.
    unsafe {
        assert_eq!(
            libc::posix_fadvise(source.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED),
            0
        );
        let range = CacheRange {
            offset: 0,
            length: 0,
        };
        let mut stats = CacheStat::default();
        assert_eq!(
            libc::syscall(451, source.as_raw_fd(), &range, &mut stats, 0),
            0
        );
        assert_eq!(
            stats.resident, 0,
            "test requires a genuinely nonresident source"
        );
    }
    let destination = tempfile::NamedTempFile::new().unwrap();
    let stats = copy_contents(&source, destination.as_file(), &mut || Ok(())).unwrap();
    assert_eq!(stats.written_bytes, 1 << 20);
    let mut bytes = vec![0; 1 << 20];
    destination.as_file().read_exact_at(&mut bytes, 0).unwrap();
    assert_eq!(bytes, vec![0x69; 1 << 20]);
}
