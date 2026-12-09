// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::FileMappingMode;
use crate::GuestMemoryBuilder;
use crate::GuestMemoryManager;
use crate::RamBackingRequest;
use pal_async::DefaultPool;
use test_with_tracing::test;

async fn map_base(file: &File, ranges: &[(MemoryRange, u64)], thp: bool) -> GuestMemoryManager {
    let mappable = sparse_mmap::new_mappable_from_file_copy_on_write(file).unwrap();
    GuestMemoryBuilder::new()
        .add_backing(
            RamBackingRequest::new(ranges.iter().map(|(range, _)| *range).collect())
                .existing_mappable(mappable.into())
                .file_mapping_mode(FileMappingMode::CopyOnWrite)
                .transparent_hugepages(thp),
        )
        .build(ranges.last().unwrap().0.end())
        .await
        .unwrap()
}

fn destination(directory: &Path, length: u64) -> File {
    let file = tempfile::tempfile_in(directory).unwrap();
    file.set_len(length).unwrap();
    file
}

fn pagemap_entry(guest: &GuestMemory, gpa: u64) -> u64 {
    let (base, _) = guest.full_mapping().unwrap();
    let mut entry = [0; 8];
    File::open("/proc/self/pagemap")
        .unwrap()
        .read_exact_at(&mut entry, (base.addr() as u64 + gpa) / PAGE_SIZE * 8)
        .unwrap();
    u64::from_ne_bytes(entry)
}

fn assert_sparse_equal(actual: &File, expected: &File) {
    assert_eq!(
        actual.metadata().unwrap().len(),
        expected.metadata().unwrap().len()
    );
    let mut left = vec![0; COPY_SIZE];
    let mut right = vec![0; COPY_SIZE];
    // Outside the union of both files' data extents, both must read as zero.
    for file in [actual, expected] {
        let mut cursor = 0;
        while let Some(data) = pal::unix::fs::seek_data(file, cursor).unwrap() {
            let end = pal::unix::fs::seek_hole(file, data).unwrap().unwrap();
            cursor = data;
            while cursor < end {
                let count = (end - cursor).min(COPY_SIZE as u64) as usize;
                actual.read_exact_at(&mut left[..count], cursor).unwrap();
                expected.read_exact_at(&mut right[..count], cursor).unwrap();
                assert_eq!(left[..count], right[..count], "offset={cursor:#x}");
                cursor += count as u64;
            }
        }
    }
}

#[test]
fn private_page_predicate_includes_swapped_and_zero_pages() {
    for (entry, dirty) in [
        (0, false),
        (FILE_PAGE, false),
        (PRESENT | FILE_PAGE, false),
        (PRESENT, true),
        (SWAPPED, true),
        (SWAPPED | FILE_PAGE, true),
    ] {
        assert_eq!(is_private_page(entry), dirty, "entry={entry:#x}");
    }
}

#[test]
fn in_place_overlay_preserves_bytes_holes_and_live_private_pages() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let named = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        let file = named.as_file();
        let length = 8 * 1024 * 1024;
        file.set_len(length).unwrap();
        file.write_all_at(&[0x91; 4096], 0x1000).unwrap();
        file.write_all_at(&[0x72; 4096], 0x30000).unwrap();
        let ranges = [(MemoryRange::new(0..length), 0)];
        let mut source = InPlaceMemorySource::new(named.reopen().unwrap(), false).unwrap();
        let manager = map_base(file, &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        guest.fill_at(0x1000, 0, 4096).unwrap();
        guest.fill_at(0xa0000, 0x53, 4096).unwrap();
        guest.fill_at(0x200000, 0x64, 5 * 1024 * 1024).unwrap();
        let mut expected = vec![0; length as usize];
        expected[0x30000..0x31000].fill(0x72);
        expected[0xa0000..0xa1000].fill(0x53);
        expected[0x200000..0x700000].fill(0x64);
        let clean = length - PAGE_SIZE;
        assert_eq!(pagemap_entry(&guest, clean) & (PRESENT | SWAPPED), 0);
        for _ in 0..2 {
            let stats = source.overlay(&guest, &ranges, &mut || Ok(())).unwrap();
            assert!(stats.dirty_pages >= 5 * 256 + 2);
            assert!(stats.punched_pages > 0);
            assert_eq!(file.metadata().unwrap().len(), length);
            let mut actual = vec![0; length as usize];
            file.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(pagemap_entry(&guest, clean) & (PRESENT | SWAPPED), 0);
        }
        let mut actual = vec![0; length as usize];
        guest.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
        let extra = sparse_mmap::SparseMapping::new(length as usize).unwrap();
        extra.map_file(0, length as usize, file, 0, false).unwrap();
        assert!(
            source
                .validate_mapping(&guest, &ranges)
                .unwrap_err()
                .to_string()
                .contains("second mapping")
        );
        drop(extra);
        source.validate_mapping(&guest, &ranges).unwrap();
    });
}

#[test]
fn fresh_sparse_overlay_skips_zero_runs_only_before_ownership() {
    DefaultPool::run_with(|_| async {
        for fresh_sparse in [false, true] {
            let named = tempfile::NamedTempFile::new().unwrap();
            let file = named.as_file();
            let length = 8 << 20;
            file.set_len(length).unwrap();
            assert_eq!(file.metadata().unwrap().blocks(), 0);
            let ranges = [(MemoryRange::new(0..length), 0)];
            let mut source =
                InPlaceMemorySource::new(named.reopen().unwrap(), fresh_sparse).unwrap();
            let manager = map_base(file, &ranges, false).await;
            let guest = manager.client().guest_memory().await.unwrap();
            guest.fill_at(0x1000, 0x31, 4096).unwrap();
            guest.fill_at(0x3000, 0, 4096).unwrap();
            guest.fill_at(0x5000, 0x53, 4096).unwrap();
            let mut mutations = 0;
            let stats = source
                .overlay(&guest, &ranges, &mut || {
                    mutations += 1;
                    Ok(())
                })
                .unwrap();
            assert_eq!(stats.skipped_zero_pages, u64::from(fresh_sparse));
            assert_eq!(stats.punch_operations, u64::from(!fresh_sparse));
            assert_eq!(mutations, if fresh_sparse { 2 } else { 3 });
            assert_eq!(file.metadata().unwrap().blocks() * 512, 2 * PAGE_SIZE);
            let mut expected = vec![0; length as usize];
            expected[0x1000..0x2000].fill(0x31);
            expected[0x5000..0x6000].fill(0x53);
            let mut actual = vec![0; length as usize];
            file.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected);

            guest.fill_at(0x1000, 0, 4096).unwrap();
            let stats = source.overlay(&guest, &ranges, &mut || Ok(())).unwrap();
            assert_eq!(stats.skipped_zero_pages, 0);
            assert_eq!(stats.punch_operations, 2);
            assert_eq!(file.metadata().unwrap().blocks() * 512, PAGE_SIZE);
            expected[0x1000..0x2000].fill(0);
            file.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected);
            guest.read_at(0, &mut actual).unwrap();
            assert_eq!(actual, expected);
            guest.fill_at(0x5000, 0, 4096).unwrap();
            for _ in 0..2 {
                let stats = source.overlay(&guest, &ranges, &mut || Ok(())).unwrap();
                assert_eq!(stats.skipped_zero_pages, 0);
                assert!(stats.punched_pages >= 3);
                assert_eq!(file.metadata().unwrap().blocks(), 0);
            }
        }
    });
}

#[test]
fn in_place_generation_is_checked_before_mutation_and_partial_replay_is_idempotent() {
    DefaultPool::run_with(|_| async {
        let named = tempfile::NamedTempFile::new().unwrap();
        named.as_file().set_len(8 << 20).unwrap();
        let ranges = [(MemoryRange::new(0..8 << 20), 0)];
        let mut source = InPlaceMemorySource::new(named.reopen().unwrap(), false).unwrap();
        let manager = map_base(named.as_file(), &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        guest.fill_at(0, 0x43, 6 << 20).unwrap();
        guest.fill_at((8 << 20) - PAGE_SIZE, 0x71, 4096).unwrap();
        named
            .as_file()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        assert!(source.overlay(&guest, &ranges, &mut || Ok(())).is_err());
        let mut source = InPlaceMemorySource::new(named.reopen().unwrap(), false).unwrap();
        assert!(
            source
                .overlay(&guest, &ranges, &mut || anyhow::bail!(
                    "injected partial overlay"
                ))
                .is_err()
        );
        let mut last = [0; 4096];
        named
            .as_file()
            .read_exact_at(&mut last, (8 << 20) - PAGE_SIZE)
            .unwrap();
        assert_eq!(
            last, [0; 4096],
            "the failing first run must precede the final private page"
        );
        source.overlay(&guest, &ranges, &mut || Ok(())).unwrap();
        let mut bytes = vec![0; 6 << 20];
        named.as_file().read_exact_at(&mut bytes, 0).unwrap();
        assert!(bytes.iter().all(|&b| b == 0x43));
        named
            .as_file()
            .read_exact_at(&mut last, (8 << 20) - PAGE_SIZE)
            .unwrap();
        assert_eq!(last, [0x71; 4096]);
    });
}

#[test]
fn in_place_hole_punch_preserves_read_mapped_large_folio_neighbours() {
    DefaultPool::run_with(|_| async {
        let named = tempfile::NamedTempFile::new().unwrap();
        named.as_file().set_len(8 << 20).unwrap();
        let ranges = [(MemoryRange::new(0..8 << 20), 0)];
        let manager = map_base(named.as_file(), &ranges, true).await;
        let guest = manager.client().guest_memory().await.unwrap();
        let mut page = [0; 4096];
        guest.read_at(2 << 20, &mut page).unwrap();
        let (base, _) = guest.full_mapping().unwrap();
        let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let header = format!("{:x}-", base.addr());
        let vma = maps.split(&header).nth(1).expect("original VMA in smaps");
        let pmd = vma
            .lines()
            .find(|line| line.starts_with("FilePmdMapped:"))
            .unwrap();
        assert!(
            pmd.split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0,
            "{pmd}"
        );
        let neighbour = (2 << 20) + 4096;
        named
            .as_file()
            .write_all_at(&[0x7b; 4096], neighbour)
            .unwrap();
        guest.read_at(neighbour, &mut page).unwrap();
        assert_eq!(page, [0x7b; 4096]);
        let mut source = InPlaceMemorySource::new(named.reopen().unwrap(), false).unwrap();
        guest.fill_at(2 << 20, 0, 4096).unwrap();
        let stats = source.overlay(&guest, &ranges, &mut || Ok(())).unwrap();
        assert!(stats.punched_pages > 0);
        guest.read_at(neighbour, &mut page).unwrap();
        assert_eq!(page, [0x7b; 4096]);
        named.as_file().read_exact_at(&mut page, neighbour).unwrap();
        assert_eq!(page, [0x7b; 4096]);
        named.as_file().read_exact_at(&mut page, 2 << 20).unwrap();
        assert_eq!(page, [0; 4096]);
    });
}

#[test]
fn private_guest_ram_is_not_inherited_by_fork() {
    DefaultPool::run_with(|_| async {
        let named = tempfile::NamedTempFile::new().unwrap();
        named.as_file().set_len(4096).unwrap();
        let ranges = [(MemoryRange::new(0..4096), 0)];
        let manager = map_base(named.as_file(), &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        guest.fill_at(0, 0x6a, 4096).unwrap();
        let (base, _) = guest.full_mapping().unwrap();
        // SAFETY: the child performs only async-signal-safe syscalls and exits;
        // it does not touch Rust locks or inherited guest RAM.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                let mut resident = 0;
                let result = libc::mincore(base.cast(), 4096, &mut resident);
                libc::_exit(if result == -1 { 0 } else { 1 });
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0);
        }
        let mut bytes = [0; 4096];
        guest.read_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, [0x6a; 4096]);
    });
}

#[test]
fn private_export_matches_expected_and_full_memory_readback() {
    DefaultPool::run_with(|_| async {
        for thp in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let length = 8 * 1024 * 1024;
            let ranges = vec![(MemoryRange::new(0..length), 0)];
            let base = destination(directory.path(), length);
            let mut expected = vec![0; length as usize];
            for offset in [0x1000, 0x30000, 0xa0000, 0xe0000] {
                expected[offset..offset + PAGE_SIZE as usize].fill(0xa5);
            }
            base.write_all_at(&expected, 0).unwrap();
            base.sync_all().unwrap();
            let original = expected.clone();
            let source = MemoryExportSource::new(&base).unwrap();
            let manager = map_base(&base, &ranges, thp).await;
            let guest = manager.client().guest_memory().await.unwrap();
            for (gpa, value) in [
                (0x1000, 0), // A nonzero base page must become all zero.
                (0x30000, 0x61),
                (0xa0000, 0x72),
                (0xe0000, 0x83),
                (length - PAGE_SIZE, 0x94),
            ] {
                let bytes = vec![value; PAGE_SIZE as usize];
                guest.write_at(gpa, &bytes).unwrap();
                expected[gpa as usize..gpa as usize + bytes.len()].copy_from_slice(&bytes);
            }
            // This base page has never been faulted into the guest mapping.
            let clean = 6 * 1024 * 1024;
            assert_eq!(pagemap_entry(&guest, clean) & (PRESENT | SWAPPED), 0);
            let output = destination(directory.path(), length);
            let stats = source.export(&guest, &output, &ranges).unwrap();
            assert!(stats.dirty_pages >= 5);
            assert_eq!(pagemap_entry(&guest, clean) & (PRESENT | SWAPPED), 0);
            let mut actual = vec![0; length as usize];
            output.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected);
            // The old M1 read operation sees the exact same paused guest bytes.
            let mut m1 = vec![0; length as usize];
            guest.read_at(0, &mut m1).unwrap();
            assert_eq!(actual, m1);
            let mut unchanged = vec![0; length as usize];
            base.read_exact_at(&mut unchanged, 0).unwrap();
            assert_eq!(unchanged, original);
        }
    });
}

#[test]
fn private_export_preserves_reserved_isa_and_packed_high_offsets() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let low_end = 3_u64 << 30;
        let high = 4_u64 << 30;
        let length = low_end + 2 * PAGE_SIZE;
        let ranges = vec![
            (MemoryRange::new(0..low_end), 0),
            (MemoryRange::new(high..high + 2 * PAGE_SIZE), low_end),
        ];
        let base = destination(directory.path(), length);
        let expected = destination(directory.path(), length);
        base.write_all_at(&[0xa5; 4096], 0x30000).unwrap();
        base.write_all_at(&[0xb6; 4096], low_end).unwrap();
        expected.write_all_at(&[0xa5; 4096], 0x30000).unwrap();
        expected.write_all_at(&[0xb6; 4096], low_end).unwrap();
        base.sync_all().unwrap();
        let source = MemoryExportSource::new(&base).unwrap();
        let manager = map_base(&base, &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        for (gpa, offset, value) in [
            (0x30000, 0x30000, 0x17),
            (0xa0000, 0xa0000, 0x28),
            (0xff000, 0xff000, 0x39),
            (low_end - PAGE_SIZE, low_end - PAGE_SIZE, 0x4a),
            (high, low_end, 0),
            (high + PAGE_SIZE, low_end + PAGE_SIZE, 0x5b),
        ] {
            guest.write_at(gpa, &[value; 4096]).unwrap();
            expected.write_all_at(&[value; 4096], offset).unwrap();
        }
        let output = destination(directory.path(), length);
        source.export(&guest, &output, &ranges).unwrap();
        assert_sparse_equal(&output, &expected);
        let mut page = [0; 4096];
        guest.read_at(high, &mut page).unwrap();
        assert_eq!(page, [0; 4096]);
        base.read_exact_at(&mut page, low_end).unwrap();
        assert_eq!(page, [0xb6; 4096]);
    });
}

#[test]
fn private_export_refuses_wrong_or_changed_file_and_layout() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let length = 2 * PAGE_SIZE;
        let ranges = vec![(MemoryRange::new(0..length), 0)];
        let base = destination(directory.path(), length);
        let source = MemoryExportSource::new(&base).unwrap();
        let manager = map_base(&base, &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        let other = destination(directory.path(), length);
        let wrong_source = MemoryExportSource::new(&other).unwrap();
        let output = destination(directory.path(), length);
        for (source, file, ranges) in [
            (&wrong_source, output.try_clone().unwrap(), ranges.clone()),
            (&source, base.try_clone().unwrap(), ranges.clone()),
            (
                &source,
                output.try_clone().unwrap(),
                vec![(MemoryRange::new(0..PAGE_SIZE), 0)],
            ),
            (
                &source,
                destination(directory.path(), PAGE_SIZE),
                ranges.clone(),
            ),
            (
                &source,
                output.try_clone().unwrap(),
                vec![(MemoryRange::new(PAGE_SIZE..3 * PAGE_SIZE), 0)],
            ),
        ] {
            assert!(source.export(&guest, &file, &ranges).is_err());
        }
        base.set_len(length + PAGE_SIZE).unwrap();
        let error = source.export(&guest, &output, &ranges).unwrap_err();
        assert!(format!("{error:#}").contains("changed after restore"));
        base.set_len(length).unwrap();
        let source = MemoryExportSource::new(&base).unwrap();
        base.write_all_at(&[0x17], 0).unwrap();
        base.set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(123)),
        )
        .unwrap();
        let output = destination(directory.path(), length);
        let error = source.export(&guest, &output, &ranges).unwrap_err();
        assert!(format!("{error:#}").contains("changed after restore"));
    });
}

#[test]
fn private_export_reports_pagemap_failure_after_base_copy() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let length = PAGE_SIZE;
        let ranges = vec![(MemoryRange::new(0..length), 0)];
        let base = destination(directory.path(), length);
        base.write_all_at(&[0xa5; 4096], 0).unwrap();
        base.sync_all().unwrap();
        let source = MemoryExportSource::new(&base).unwrap();
        let manager = map_base(&base, &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        let output = destination(directory.path(), length);
        let empty_pagemap = destination(directory.path(), 0);
        let error = source
            .export_with_pagemap(&guest, &output, &ranges, &empty_pagemap)
            .unwrap_err();
        assert!(format!("{error:#}").contains("failed to read RAM pagemap"));
    });
}

#[test]
fn private_export_survives_link_mode_and_unlink_changes() {
    use std::os::unix::fs::PermissionsExt;

    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let base = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        let length = 2 * PAGE_SIZE;
        base.as_file().set_len(length).unwrap();
        base.as_file().write_all_at(&[0xa5; 8192], 0).unwrap();
        base.as_file().sync_all().unwrap();
        let ranges = vec![(MemoryRange::new(0..length), 0)];
        let source = MemoryExportSource::new(base.as_file()).unwrap();
        let manager = map_base(base.as_file(), &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        guest.write_at(0, &[0x17; 4096]).unwrap();
        let link = directory.path().join("another-view");
        let mut expected = vec![0xa5; length as usize];
        expected[..4096].fill(0x17);
        for change in 0..4 {
            match change {
                0 => std::fs::hard_link(base.path(), &link).unwrap(),
                1 => std::fs::remove_file(&link).unwrap(),
                2 => base
                    .as_file()
                    .set_permissions(std::fs::Permissions::from_mode(0o640))
                    .unwrap(),
                3 => std::fs::remove_file(base.path()).unwrap(),
                _ => unreachable!(),
            }
            let output = destination(directory.path(), length);
            source.export(&guest, &output, &ranges).unwrap();
            let mut actual = vec![0; length as usize];
            output.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected, "metadata change {change}");
        }
    });
}

#[test]
fn mapping_accepts_mount_device_without_relaxing_inode_or_offset() {
    let source = FileGeneration {
        device: libc::makedev(42, 3),
        inode: 77,
        length: PAGE_SIZE,
        modified: (0, 0),
    };
    let ranges = [(MemoryRange::new(0..PAGE_SIZE), 0)];
    let maps = "1000-2000 rw-p 00000000 00:25 77 /base\n";
    let check_path = |_, _| Ok(());
    let mount = |device| {
        Some(MountMappingIdentity {
            device,
            check_path: &check_path,
        })
    };
    assert!(validate_mapping(maps, 0x1000, &ranges, &source, None).is_err());
    assert!(validate_mapping(maps, 0x1000, &ranges, &source, mount((0, 37))).is_ok());
    assert!(validate_mapping(maps, 0x1000, &ranges, &source, mount((0, 38))).is_err());
    for maps in [
        "1000-2000 rw-p 00000000 00:25 78 /different-inode\n",
        "1000-2000 rw-p 00001000 00:25 77 /different-offset\n",
        "1000-2000 rw-s 00000000 00:25 77 /shared\n",
    ] {
        assert!(validate_mapping(maps, 0x1000, &ranges, &source, mount((0, 37))).is_err());
    }
}

#[test]
fn subvolume_inode_collision_requires_the_same_descriptor_path() {
    let source = FileGeneration {
        device: libc::makedev(42, 3),
        inode: 77,
        length: PAGE_SIZE,
        modified: (0, 0),
    };
    let mounts = "102 1 0:37 / /btrfs rw - btrfs /dev/loop0 rw\n";
    let device = mount_device_from_info(mounts, 102).unwrap();
    let maps = "1000-2000 rw-p 00000000 00:25 77 /btrfs/snapshot/memory.bin\n";
    let ranges = [(MemoryRange::new(0..PAGE_SIZE), 0)];
    let check_path = |low, high| {
        assert_eq!((low, high), (0x1000, 0x2000));
        validate_mapping_paths(
            Path::new("/btrfs/original/memory.bin"),
            Path::new("/btrfs/snapshot/memory.bin"),
        )
    };
    let error = validate_mapping(
        maps,
        0x1000,
        &ranges,
        &source,
        Some(MountMappingIdentity {
            device,
            check_path: &check_path,
        }),
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("does not match the base descriptor")
    );
}

#[test]
fn other_mapping_scan_disambiguates_subvolume_inode_collisions() {
    let source = FileGeneration {
        device: libc::makedev(42, 3),
        inode: 77,
        length: PAGE_SIZE,
        modified: (0, 0),
    };
    let ranges = [(MemoryRange::new(0..PAGE_SIZE), 0)];
    let maps = "1000-2000 rw-p 00000000 00:25 77 /btrfs/main/memory.bin\n\
                9000-a000 r-xp 00000000 00:25 77 /btrfs/other/binary\n";
    let descriptor = Path::new("/btrfs/main/memory.bin");
    let same_path = |low, _| {
        let mapping = if low == 0x1000 {
            descriptor
        } else {
            Path::new("/btrfs/other/binary")
        };
        Ok(validate_mapping_paths(descriptor, mapping).is_ok())
    };
    reject_other_mappings(maps, 0x1000, &ranges, &source, (0, 37), &same_path).unwrap();
    assert!(
        reject_other_mappings(maps, 0x1000, &ranges, &source, (0, 37), &|_, _| Ok(true))
            .unwrap_err()
            .to_string()
            .contains("second mapping")
    );
    assert!(
        reject_other_mappings(maps, 0x1000, &ranges, &source, (0, 37), &|_, _| {
            anyhow::bail!("path lookup failed")
        })
        .unwrap_err()
        .to_string()
        .contains("path lookup failed")
    );
    let source = FileGeneration {
        device: libc::makedev(0, 37),
        ..source
    };
    assert!(
        reject_other_mappings(maps, 0x1000, &ranges, &source, (0, 37), &|_, _| {
            panic!("the original device does not require path disambiguation")
        })
        .unwrap_err()
        .to_string()
        .contains("second mapping")
    );
}

#[test]
fn proc_mapping_paths_match_raw_names_and_deleted_files_without_privilege() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let base = tempfile::Builder::new()
            .prefix("base with spaces\nand (deleted)-")
            .tempfile_in(directory.path())
            .unwrap();
        let length = 2 * PAGE_SIZE;
        base.as_file().set_len(length).unwrap();
        let ranges = [(MemoryRange::new(0..length), 0)];
        let manager = map_base(base.as_file(), &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        let (mapping, _) = guest.full_mapping().unwrap();
        let mut source = FileGeneration::read(base.as_file()).unwrap();
        let check_path = |low, high| validate_mapping_path(base.as_file(), low, high);
        for deleted in [false, true] {
            if deleted {
                std::fs::remove_file(base.path()).unwrap();
            }
            let device = mount_superblock_device(base.as_file()).unwrap();
            source.device = libc::makedev(device.0, device.1 ^ 1);
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            validate_mapping(
                &maps,
                mapping.addr() as u64,
                &ranges,
                &source,
                Some(MountMappingIdentity {
                    device,
                    check_path: &check_path,
                }),
            )
            .unwrap();
        }
    });
}

#[test]
fn mount_lookup_failure_keeps_the_original_mapping_error_primary() {
    let error: anyhow::Error = MappingIdentityLookupError {
        mapping: anyhow::anyhow!("original mapping inode mismatch"),
        lookup: anyhow::anyhow!("mountinfo unavailable"),
    }
    .into();
    assert!(
        error
            .to_string()
            .starts_with("original mapping inode mismatch")
    );
    assert!(error.to_string().contains("mountinfo unavailable"));
    assert_eq!(
        error.root_cause().to_string(),
        "original mapping inode mismatch"
    );
}

#[test]
fn mount_device_is_selected_by_descriptor_mount_id() {
    let mounts = "101 1 0:23 / /other rw - btrfs /dev/loop0 rw\n\
                  102 1 0:37 /subvol /path\\040with\\040spaces rw - btrfs /dev/loop0 rw\n";
    assert_eq!(mount_device_from_info(mounts, 102).unwrap(), (0, 37));
    assert!(mount_device_from_info(mounts, 103).is_err());
}

#[test]
fn zero_private_pages_reclaim_base_extents_and_preserve_base_holes() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let length = 2 * 1024 * 1024;
        let ranges = vec![(MemoryRange::new(0..length), 0)];
        let base = destination(directory.path(), length);
        base.write_all_at(&[0xa5; 65536], 0).unwrap();
        base.sync_all().unwrap();
        let allocated = base.metadata().unwrap().blocks() * 512;
        let source = MemoryExportSource::new(&base).unwrap();
        let manager = map_base(&base, &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        for gpa in [0, 1024 * 1024] {
            guest.write_at(gpa, &[0; 32768]).unwrap();
        }

        let output = destination(directory.path(), length);
        let stats = source.export(&guest, &output, &ranges).unwrap();
        assert!(stats.punched_pages >= 16);
        assert!(output.metadata().unwrap().blocks() * 512 <= allocated - 32768);
        assert_eq!(output.metadata().unwrap().len(), length);
        let mut bytes = vec![0; length as usize];
        output.read_exact_at(&mut bytes, 0).unwrap();
        let mut expected = vec![0; length as usize];
        expected[32768..65536].fill(0xa5);
        assert_eq!(bytes, expected);
        let mut original = [0; 65536];
        base.read_exact_at(&mut original, 0).unwrap();
        assert_eq!(original, [0xa5; 65536]);
    });
}

#[test]
fn private_runs_cross_the_bounded_overlay_buffer_without_losing_offsets() {
    DefaultPool::run_with(|_| async {
        let directory = tempfile::tempdir().unwrap();
        let length = 9 * 1024 * 1024;
        let ranges = vec![(MemoryRange::new(0..length), 0)];
        let base = destination(directory.path(), length);
        let mut expected = vec![0xa5; length as usize];
        base.write_all_at(&expected, 0).unwrap();
        base.sync_all().unwrap();
        let source = MemoryExportSource::new(&base).unwrap();
        let manager = map_base(&base, &ranges, false).await;
        let guest = manager.client().guest_memory().await.unwrap();
        expected[..6 * 1024 * 1024].fill(0x71);
        expected[COPY_SIZE - 4096..COPY_SIZE + 4096].fill(0);
        guest.write_at(0, &expected[..6 * 1024 * 1024]).unwrap();
        let output = destination(directory.path(), length);
        let stats = source.export(&guest, &output, &ranges).unwrap();
        assert_eq!(stats.dirty_pages, 6 * 1024 * 1024 / PAGE_SIZE);
        assert_eq!(stats.punched_pages, 2);
        let mut actual = vec![0; length as usize];
        output.read_exact_at(&mut actual, 0).unwrap();
        assert_eq!(actual, expected);
    });
}
