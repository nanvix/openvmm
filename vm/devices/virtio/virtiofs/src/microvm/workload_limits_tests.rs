// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Capacity admission, incremental accounting, and directory chunk regressions.

use super::file::DirectorySnapshotBudget;
use super::profile::MICROVM_ATTACHMENT_ID;
use super::profile::MicroVmFsLimits;
use super::profile::MicroVmVirtioFsProfile;
use super::profile::microvm_root_identity;
use super::saved_state as saved;
use super::state::encode_relative_path;
use crate::InodeMap;
use crate::VirtioFs;
use crate::file::VirtioFsFile;
use crate::inode::AliasUsage;
use crate::inode::VirtioFsInode;
use crate::inode::VirtioFsVolume;
use fuse::SessionState;
use fuse::protocol::FUSE_ROOT_ID;
use std::path::Path;
use std::sync::Arc;
use test_with_tracing::test;

fn profile(root: &Path) -> MicroVmVirtioFsProfile {
    MicroVmVirtioFsProfile::from_attachment(
        MICROVM_ATTACHMENT_ID.to_owned(),
        microvm_root_identity(root).unwrap(),
        true,
        Vec::new(),
    )
    .unwrap()
    .with_limits(MicroVmFsLimits::Workload)
}

fn volume(root: &Path, id: u32) -> Arc<VirtioFsVolume> {
    Arc::new(VirtioFsVolume::new(lxutil::LxVolume::new(root).unwrap(), id, false).unwrap())
}

fn node(
    volume: &Arc<VirtioFsVolume>,
    stat: &mut lx::Stat,
    ino: u64,
    path: String,
    kind: u32,
) -> VirtioFsInode {
    stat.inode_nr = ino;
    stat.mode = kind | 0o755;
    VirtioFsInode::with_attr(Arc::clone(volume), path.into(), stat)
}

fn assert_usage(map: &InodeMap) {
    let mut total = AliasUsage::default();
    for inode in map.inodes_by_node_id.values.values() {
        let aliases = inode.aliases();
        let usage = AliasUsage {
            count: aliases.len(),
            bytes: aliases
                .iter()
                .map(|path| encode_relative_path(path).unwrap().len())
                .sum(),
        };
        assert_eq!(inode.usage, usage);
        total.count += usage.count;
        total.bytes += usage.bytes;
    }
    assert_eq!(map.microvm_alias_usage(), (total.count, total.bytes));
}

#[test]
fn t_a2_differential_inodemap() {
    let temporary = tempfile::tempdir().unwrap();
    let volumes = [volume(temporary.path(), 0), volume(temporary.path(), 1)];
    let mut stat = volumes[0].lstat("").unwrap();
    let mut map = InodeMap::new(true);
    let (_, old) = map
        .insert(node(
            &volumes[0],
            &mut stat,
            42,
            "a/retyped".into(),
            lx::S_IFREG,
        ))
        .unwrap();
    let (_, new) = map
        .insert(node(
            &volumes[0],
            &mut stat,
            42,
            "a/retyped".into(),
            lx::S_IFDIR,
        ))
        .unwrap();
    map.forget(old, 1);
    assert_eq!(map.inodes_by_key.values().next().unwrap().1, new);
    assert_usage(&map);
    let mut seed = 0x4d59_5df4_d0f3_3173u64;
    for step in 0..2500 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let volume_id = ((seed >> 17) & 1) as u32;
        let path = format!(
            "{}/n{}",
            if seed & 8 == 0 { "a" } else { "longer" },
            seed >> 24 & 31
        );
        let mut ids: Vec<_> = map.inodes_by_node_id.values.keys().copied().collect();
        ids.sort_unstable();
        let selected = ids.get((seed as usize) % ids.len().max(1)).copied();
        match step % 10 {
            0 | 1 => {
                let kind = if seed & 16 == 0 {
                    lx::S_IFREG
                } else {
                    lx::S_IFDIR
                };
                map.insert(node(
                    &volumes[volume_id as usize],
                    &mut stat,
                    seed >> 32 & 31,
                    path,
                    kind,
                ))
                .unwrap();
            }
            2 => {
                if let Some(id) = selected {
                    map.add_alias(id, path.into()).unwrap();
                }
            }
            3 => {
                if let Some(id) = selected {
                    map.forget(id, 1 + (seed >> 7 & 3));
                }
            }
            4 => map.remove_alias_prefix(volume_id, Path::new("a")).unwrap(),
            5 => map
                .rename_alias_prefix(volume_id, Path::new("a"), Path::new("longer"))
                .unwrap(),
            6 => map
                .exchange_alias_prefixes(volume_id, Path::new("a"), Path::new("longer"))
                .unwrap(),
            7 => {
                let reservation = map.reserve().unwrap();
                if seed & 64 == 0 {
                    map.release_reservation(&reservation);
                } else {
                    let inode = node(
                        &volumes[volume_id as usize],
                        &mut stat,
                        seed >> 32 & 31,
                        path,
                        lx::S_IFREG,
                    );
                    map.insert_reserved(&reservation, inode).unwrap();
                }
            }
            8 => {
                if let Some(id) = selected {
                    let path = map.get(id).unwrap().clone_path();
                    map.add_alias(id, path.clone()).unwrap();
                    map.add_alias(id, path).unwrap();
                }
            }
            9 => {
                if step % 97 == 0 {
                    map.clear();
                }
            }
            _ => unreachable!(),
        }
        assert_usage(&map);
    }
    map.clear();
    assert_usage(&map);
}

#[test]
fn ordinary_alias_accounting_does_not_visit_unrelated_nodes() {
    let temporary = tempfile::tempdir().unwrap();
    let volume = volume(temporary.path(), 0);
    let mut stat = volume.lstat("").unwrap();
    let bounds = MicroVmFsLimits::Workload.bounds();
    let mut map = InodeMap::new(true);
    for ino in 1..=10000 {
        map.insert(node(
            &volume,
            &mut stat,
            ino,
            format!("n{ino}"),
            lx::S_IFREG,
        ))
        .unwrap();
    }
    crate::inode::ALIAS_VISITS.with(|visits| visits.set(0));
    crate::inode::DEDUP_VISITS.with(|visits| visits.set(0));
    let (_, id) = map
        .insert_microvm(
            node(&volume, &mut stat, 1, "alias".into(), lx::S_IFREG),
            &bounds,
        )
        .unwrap();
    map.forget(id, 1);
    let (_, id) = map
        .insert_microvm(
            node(&volume, &mut stat, 10001, "new".into(), lx::S_IFREG),
            &bounds,
        )
        .unwrap();
    map.forget(id, 1);
    assert!(crate::inode::ALIAS_VISITS.with(|visits| visits.get()) <= 2);
    assert!(crate::inode::DEDUP_VISITS.with(|visits| visits.get()) <= 8);
    assert_usage(&map);
}

#[test]
fn workload_inode_alias_and_handle_admission_recovers() {
    let temporary = tempfile::tempdir().unwrap();
    let volume = volume(temporary.path(), 0);
    let mut stat = volume.lstat("").unwrap();
    let bounds = MicroVmFsLimits::Workload.bounds();
    let mut map = InodeMap::new(true);
    for index in 0..bounds.max_inodes {
        map.insert_microvm(
            node(
                &volume,
                &mut stat,
                index as u64,
                format!("n{index}"),
                lx::S_IFREG,
            ),
            &bounds,
        )
        .unwrap();
    }
    let before = map.microvm_alias_usage();
    assert_eq!(
        map.preflight_microvm_new_inode(Path::new("full"), &bounds),
        Err(lx::Error::ENOSPC)
    );
    assert_eq!(map.microvm_alias_usage(), before);
    let mut ids: Vec<_> = map.inodes_by_node_id.values.keys().copied().collect();
    ids.sort_unstable();
    for &id in &ids {
        map.add_alias(id, format!("alias-{id}").into()).unwrap();
    }
    assert_eq!(map.microvm_alias_usage().0, bounds.max_aliases);
    let first = map.get(ids[0]).unwrap();
    assert_eq!(
        map.preflight_microvm_alias_add(&first, Path::new("third"), &bounds),
        Err(lx::Error::ENOSPC)
    );
    map.forget(ids[0], 1);
    map.preflight_microvm_new_inode(Path::new("recovered"), &bounds)
        .unwrap();
    assert_usage(&map);
    map.clear();
    let (inode, id) = map
        .insert(node(&volume, &mut stat, 1, "n".into(), lx::S_IFREG))
        .unwrap();
    for index in 1..bounds.max_aliases_per_inode {
        map.add_alias(id, format!("h{index}").into()).unwrap();
    }
    map.preflight_microvm_alias_add(&inode, Path::new("n"), &bounds)
        .unwrap();
    assert_eq!(
        map.preflight_microvm_alias_add(&inode, Path::new("new"), &bounds),
        Err(lx::Error::ENOSPC)
    );
    let mut byte_bound = bounds;
    byte_bound.max_alias_bytes = map.microvm_alias_usage().1;
    assert_eq!(
        map.preflight_microvm_new_inode(Path::new("bytes"), &byte_bound),
        Err(lx::Error::E2BIG)
    );
    let oversized = "x".repeat(bounds.max_path_bytes + 1);
    assert_eq!(
        map.preflight_microvm_new_inode(Path::new(&oversized), &bounds),
        Err(lx::Error::E2BIG)
    );
    drop(map);
    let fs = VirtioFs::new_microvm(temporary.path(), profile(temporary.path())).unwrap();
    let file = Arc::new(
        fs.get_inode(FUSE_ROOT_ID)
            .unwrap()
            .open(lx::O_RDONLY)
            .unwrap(),
    );
    {
        let mut files = fs.inner.files.write();
        for _ in 0..bounds.max_handles {
            files.insert(Arc::clone(&file)).unwrap();
        }
    }
    assert_eq!(fs.preflight_file_insert(), Err(lx::Error::ENOSPC));
    fs.inner.files.write().remove(1);
    fs.preflight_file_insert().unwrap();
}

fn entry(name: Vec<u8>, cookie: u64) -> saved::SavedDirectoryEntry {
    saved::SavedDirectoryEntry {
        name,
        next_cookie: cookie,
        guest_inode_id: cookie,
        kind: u32::from(lx::DT_REG),
    }
}

#[test]
fn workload_directory_entry_and_byte_boundaries() {
    let bounds = MicroVmFsLimits::Workload.bounds();
    let mut entries: Vec<_> = (0..bounds.max_directory_entries_per_handle)
        .map(|index| entry(format!("{index:064x}").into_bytes(), index as u64 + 1))
        .collect();
    VirtioFsFile::validate_directory_entries(&entries, &bounds).unwrap();
    entries[0].name.push(b'x');
    assert_eq!(
        VirtioFsFile::validate_directory_entries(&entries, &bounds),
        Err(lx::Error::E2BIG)
    );
    entries[0].name.pop();
    entries.push(entry(b"one-more".to_vec(), entries.len() as u64 + 1));
    assert_eq!(
        VirtioFsFile::validate_directory_entries(&entries, &bounds),
        Err(lx::Error::E2BIG)
    );
    entries.pop();
    entries[0].name = vec![b'x'; bounds.max_directory_entry_name_bytes + 1];
    assert_eq!(
        VirtioFsFile::validate_directory_entries(&entries, &bounds),
        Err(lx::Error::EINVAL)
    );
}

#[test]
fn directory_budget_concurrent_exhaustion_and_recovery() {
    let mut bounds = MicroVmFsLimits::Workload.bounds();
    bounds.max_directory_entries = 8;
    bounds.max_directory_bytes = 24;
    let budget = Arc::new(DirectorySnapshotBudget::new(&bounds));
    let entries = [entry(b"abc".to_vec(), 1)];
    let ready = std::sync::Barrier::new(9);
    let release = std::sync::Barrier::new(9);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let (budget, entries, ready, release) =
                (Arc::clone(&budget), &entries, &ready, &release);
            scope.spawn(move || {
                let charge = budget.charge(entries);
                ready.wait();
                release.wait();
                assert!(charge.is_ok());
                drop(charge);
            });
        }
        ready.wait();
        let overflow = budget.charge(&entries).err();
        release.wait();
        assert_eq!(overflow, Some(lx::Error::ENOSPC));
    });
    assert_eq!(
        budget.charge(&[entry(vec![b'x'; 25], 1)]).err(),
        Some(lx::Error::ENOSPC)
    );
    let all = vec![entries[0].clone(); 8];
    let charge = budget.charge(&all).unwrap();
    assert_eq!(budget.charge(&entries).err(), Some(lx::Error::ENOSPC));
    drop(charge);
    budget.charge(&all).unwrap();
    let bounds = MicroVmFsLimits::Workload.bounds();
    let budget = Arc::new(DirectorySnapshotBudget::new(&bounds));
    let part: Vec<_> = (0..bounds.max_directory_entries / 4)
        .map(|index| entry(format!("{index:0128x}").into_bytes(), index as u64 + 1))
        .collect();
    let charges: Vec<_> = (0..4).map(|_| budget.charge(&part).unwrap()).collect();
    assert_eq!(budget.charge(&entries).err(), Some(lx::Error::ENOSPC));
    drop(charges);
    budget.charge(&part).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn workload_10050_entries_chunk_both_directory_protocols_and_restore() {
    let temporary = tempfile::tempdir().unwrap();
    let filename = |index| format!("entry-{index:05}-{}", "x".repeat(160));
    for index in 0..10050 {
        std::fs::write(temporary.path().join(filename(index)), b"").unwrap();
    }
    let default = VirtioFs::new_microvm(
        temporary.path(),
        profile(temporary.path()).with_limits(MicroVmFsLimits::Default),
    )
    .unwrap();
    let directory = default
        .get_inode(FUSE_ROOT_ID)
        .unwrap()
        .open(lx::O_RDONLY)
        .unwrap();
    assert_eq!(
        directory.read_dir(&default, 0, 512, false).unwrap_err(),
        lx::Error::E2BIG
    );
    let p = profile(temporary.path());
    let fs = VirtioFs::new_microvm(temporary.path(), p.clone()).unwrap();
    let fh = fs
        .insert_file(
            fs.get_inode(FUSE_ROOT_ID)
                .unwrap()
                .open(lx::O_RDONLY)
                .unwrap(),
        )
        .unwrap();
    let directory = fs.get_file(FUSE_ROOT_ID, fh).unwrap();
    directory.read_dir(&fs, 0, 512, false).unwrap();
    let snapshot = Arc::clone(&directory.directory_snapshot.read().entries);
    let expected: std::collections::BTreeSet<_> = [".", ".."]
        .into_iter()
        .map(str::to_owned)
        .chain((0..10050).map(filename))
        .collect();
    for plus in [false, true] {
        super::file::COOKIE_VISITS.with(|visits| visits.set(0));
        let found = crate::tests::read_directory(&fs, &directory, 0, 512, plus);
        assert_eq!(
            found.into_keys().collect::<std::collections::BTreeSet<_>>(),
            expected
        );
        let visits = super::file::COOKIE_VISITS.with(|visits| visits.get());
        assert!(visits > 0 && visits <= expected.len() * 16, "{visits}");
        assert!(Arc::ptr_eq(
            &snapshot,
            &directory.directory_snapshot.read().entries
        ));
    }
    assert_eq!(
        directory.read_dir(&fs, u64::MAX, 512, false).unwrap_err(),
        lx::Error::EINVAL
    );
    assert_eq!(fs.inner.inodes.read().microvm_alias_usage(), (1, 0));
    // Three live listings exceed Default's aggregate names, not Workload's.
    for _ in 0..2 {
        let fh = fs
            .insert_file(
                fs.get_inode(FUSE_ROOT_ID)
                    .unwrap()
                    .open(lx::O_RDONLY)
                    .unwrap(),
            )
            .unwrap();
        fs.get_file(FUSE_ROOT_ID, fh)
            .unwrap()
            .read_dir(&fs, 0, 512, false)
            .unwrap();
    }
    let state = fs.save_microvm_state(&p, SessionState::default()).unwrap();
    let blob = vmcore::save_restore::SavedStateBlob::new(state);
    assert!(blob.encoded_len() < 256 * 1024 * 1024);
    let restored = VirtioFs::new_microvm(temporary.path(), p.clone()).unwrap();
    let session = fuse::Session::new(restored.clone());
    restored
        .restore_microvm_state(&p, blob.parse().unwrap(), &session)
        .unwrap();
    let file = restored.get_file(FUSE_ROOT_ID, fh).unwrap();
    let offset = snapshot[5000].next_cookie;
    let remaining: std::collections::BTreeSet<_> = snapshot[5001..]
        .iter()
        .map(|entry| String::from_utf8(entry.name.clone()).unwrap())
        .collect();
    for plus in [false, true] {
        assert_eq!(
            crate::tests::read_directory(&restored, &file, offset, 512, plus)
                .into_keys()
                .collect::<std::collections::BTreeSet<_>>(),
            remaining
        );
    }
    assert_usage(&restored.inner.inodes.read());
}

#[pal_async::async_test]
async fn workload_device_uses_the_existing_profile_entry_point(driver: pal_async::DefaultDriver) {
    let temporary = tempfile::tempdir().unwrap();
    let p = profile(temporary.path());
    let fs = VirtioFs::new_microvm(temporary.path(), p.clone()).unwrap();
    let driver_source =
        vmcore::vm_task::VmTaskDriverSource::new(vmcore::vm_task::SingleDriverBackend::new(driver));
    assert!(
        crate::virtio::VirtioFsDevice::new_microvm(
            &driver_source,
            p.clone().with_limits(MicroVmFsLimits::Default),
            fs.clone(),
            None
        )
        .is_err()
    );
    crate::virtio::VirtioFsDevice::new_microvm(&driver_source, p, fs, None).unwrap();
}
