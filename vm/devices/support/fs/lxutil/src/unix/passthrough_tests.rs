// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::FsIdentity;
use crate::LxCreateOptions;
use crate::ensure_passthrough_capabilities;
use crate::with_creation_identity;
use crate::with_dropped_fsetid;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::panic::catch_unwind;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use test_with_tracing::test;

const CAP_FSETID: u32 = 1 << 4;
const CREATION_CAPS: u32 = (1 << 1) | CAP_FSETID;
type Caps = [[u32; 3]; 2];

fn caps() -> Caps {
    let mut header = [0x2008_0522u32, 0];
    let mut data = Caps::default();
    // SAFETY: Linux capability ABI v3 writes two three-word records for this thread.
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_capget, header.as_mut_ptr(), data.as_mut_ptr()) },
        0
    );
    data
}

fn set_caps(data: &Caps) {
    let header = [0x2008_0522u32, 0];
    // SAFETY: The header and two records have the capability ABI v3 layout.
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) },
        0
    );
}

fn set_identity(identity: FsIdentity) {
    // SAFETY: Raw syscalls change only this isolated test thread.
    unsafe {
        libc::syscall(libc::SYS_setfsgid, libc::c_long::from(identity.gid));
        libc::syscall(libc::SYS_setfsuid, libc::c_long::from(identity.uid));
    }
    assert_eq!(FsIdentity::current(), identity);
}

fn child(name: &str) -> bool {
    const CHILD: &str = "LXUTIL_PASSTHROUGH_CHILD";
    if std::env::var_os(CHILD).as_deref() == Some(ffi::OsStr::new(name)) {
        println!("PASSTHROUGH_CHILD:{name}");
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("unix::passthrough_tests::{name}"),
            "--include-ignored",
            "--no-capture",
        ])
        .env(CHILD, name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(&format!("PASSTHROUGH_CHILD:{name}")),
        "the exact child test did not run"
    );
    false
}

fn volume(directory: &tempfile::TempDir) -> LxVolume {
    LxVolume::new(directory.path(), &Default::default()).unwrap()
}

fn preserving(mode: u32) -> LxCreateOptions {
    LxCreateOptions::new_preserving_mode(mode, 0, 0)
}

#[test]
fn creation_identity_rejects_invalid_ids_and_restores_on_error_and_unwind() {
    let original = FsIdentity::current();
    let before = caps();
    for identity in [
        FsIdentity {
            uid: u32::MAX,
            ..original
        },
        FsIdentity {
            gid: u32::MAX,
            ..original
        },
    ] {
        assert_eq!(
            with_creation_identity(identity, || panic!("invalid identity ran")),
            Err(lx::Error::EPERM)
        );
    }
    if before[0][0] & (1 << 7) == 0 {
        let forbidden = FsIdentity {
            uid: original.uid ^ 1,
            ..original
        };
        assert_eq!(
            with_creation_identity(forbidden, || panic!("failed switch ran the operation")),
            Err(lx::Error::EPERM)
        );
        assert_eq!(FsIdentity::current(), original);
        assert_eq!(caps(), before);
    }
    let result = with_creation_identity(original, || {
        let inside = caps();
        assert_eq!(inside[0][0], before[0][0] & CREATION_CAPS);
        assert_eq!(inside[1][0], 0);
        Err::<(), _>(lx::Error::EIO)
    });
    assert_eq!(result, Ok(Err(lx::Error::EIO)));
    assert_eq!(caps(), before);
    assert!(
        catch_unwind(|| {
            with_creation_identity(original, || panic!("operation unwound")).unwrap()
        })
        .is_err()
    );
    assert_eq!(FsIdentity::current(), original);
    assert_eq!(caps(), before);
}

#[test]
fn preflight_and_dropped_fsetid_do_not_leak_credential_changes() {
    let before = caps();
    let required = CREATION_CAPS | (1 << 0) | (1 << 3) | (1 << 6) | (1 << 7);
    assert_eq!(
        ensure_passthrough_capabilities().is_ok(),
        before[0][1] & required == required
    );
    assert_eq!(caps(), before);
    with_dropped_fsetid(|| {
        let mut expected = before;
        expected[0][0] &= !CAP_FSETID;
        assert_eq!(caps(), expected);
    })
    .unwrap();
    assert_eq!(caps(), before);
}

#[test]
fn preserving_mode_is_exclusive_opt_in_and_respects_default_acls() {
    if !child("preserving_mode_is_exclusive_opt_in_and_respects_default_acls") {
        return;
    }
    // SAFETY: This test is re-executed in its own child process under either runner.
    unsafe { libc::umask(0o022) };
    let directory = tempfile::tempdir().unwrap();
    let volume = volume(&directory);
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_RDWR;
    let ordinary = volume
        .open(
            Path::new("ordinary"),
            flags,
            Some(LxCreateOptions::new(0o666, 0, 0)),
        )
        .unwrap();
    assert_eq!(ordinary.fstat().unwrap().mode & 0o7777, 0o644);
    let default = volume
        .open(
            Path::new("default"),
            flags,
            Some(LxCreateOptions::default()),
        )
        .unwrap();
    assert_eq!(default.fstat().unwrap().mode & 0o7777, 0);
    let file = volume
        .open(Path::new("file"), flags, Some(preserving(0o666)))
        .unwrap();
    assert_eq!(file.fstat().unwrap().mode & 0o7777, 0o666);
    assert_eq!(
        volume
            .open(Path::new("ordinary"), flags, Some(preserving(0o777)))
            .err(),
        Some(lx::Error::EEXIST)
    );
    volume
        .open(
            Path::new("ordinary"),
            libc::O_CREAT | libc::O_RDWR,
            Some(preserving(0o777)),
        )
        .unwrap();
    assert_eq!(
        volume.lstat(Path::new("ordinary")).unwrap().mode & 0o7777,
        0o644
    );
    assert_eq!(
        volume
            .mkdir_stat(Path::new("directory"), preserving(0o777))
            .unwrap()
            .mode
            & 0o7777,
        0o777
    );
    assert_eq!(
        volume
            .mknod_stat(Path::new("fifo"), preserving(lx::S_IFIFO | 0o666), 0)
            .unwrap()
            .mode
            & 0o7777,
        0o666
    );

    volume
        .mkdir(Path::new("acl"), LxCreateOptions::new(0o777, 0, 0))
        .unwrap();
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (0x01u16, 7u16, u32::MAX),
        (0x02, 6, 65530),
        (0x04, 5, u32::MAX),
        (0x10, 5, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&permissions.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    let parent = util::path_to_cstr(&directory.path().join("acl")).unwrap();
    // SAFETY: The encoded Linux POSIX default ACL and pathname remain valid for the call.
    assert_eq!(
        unsafe {
            libc::setxattr(
                parent.as_ptr(),
                c"system.posix_acl_default".as_ptr(),
                acl.as_ptr().cast(),
                acl.len(),
                0,
            )
        },
        0
    );
    let acl_file = volume
        .open(Path::new("acl/file"), flags, Some(preserving(0o666)))
        .unwrap();
    assert_eq!(acl_file.fstat().unwrap().mode & 0o7777, 0o640);
    assert_eq!(
        volume
            .mkdir_stat(Path::new("acl/directory"), preserving(0o777))
            .unwrap()
            .mode
            & 0o7777,
        0o750
    );
    assert_eq!(
        volume
            .mknod_stat(Path::new("acl/fifo"), preserving(lx::S_IFIFO | 0o666), 0)
            .unwrap()
            .mode
            & 0o7777,
        0o640
    );
    directory.close().unwrap();
}

#[test]
fn mode_restoration_rejects_replaced_inodes_and_symlinks() {
    let directory = tempfile::tempdir().unwrap();
    let volume = volume(&directory);
    let original = directory.path().join("file");
    std::fs::write(&original, b"original").unwrap();
    std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o600)).unwrap();
    let parent = util::Parent::new(&volume.root, Path::new("file")).unwrap();
    let stat = util::stat_at(parent.directory(), parent.name).unwrap();
    std::fs::rename(&original, directory.path().join("saved")).unwrap();
    std::fs::write(&original, b"replacement").unwrap();
    std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o600)).unwrap();
    let observed = util::restore_created_mode_at(&parent, 0o777, stat);
    assert_eq!(std::fs::metadata(&original).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(
        std::fs::metadata(directory.path().join("saved"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    assert_eq!(
        observed.inode_id,
        std::fs::metadata(directory.path().join("saved"))
            .unwrap()
            .ino()
    );
    std::fs::remove_file(&original).unwrap();
    std::os::unix::fs::symlink("saved", &original).unwrap();
    let symlink_stat = util::stat_at(parent.directory(), parent.name).unwrap();
    util::restore_created_mode_at(&parent, 0o777, symlink_stat);
    assert_eq!(
        std::fs::metadata(directory.path().join("saved"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    directory.close().unwrap();
}

#[test]
#[ignore = "requires filesystem passthrough capabilities"]
fn creation_identity_limits_nonroot_effective_caps_and_restores_them() {
    ensure_passthrough_capabilities().unwrap();
    std::thread::spawn(|| {
        let original = FsIdentity::current();
        let all = caps();
        let nonroot = FsIdentity {
            uid: 4242,
            gid: 4343,
        };
        set_identity(nonroot);
        set_caps(&all);
        assert_ne!(caps()[0][0] & (1 << 3), 0);
        let directory = tempfile::tempdir().unwrap();
        let volume = volume(&directory);
        let caller = FsIdentity {
            uid: 5252,
            gid: 5353,
        };
        let mut no_setuid = all;
        no_setuid[0][0] &= !(1 << 7);
        set_caps(&no_setuid);
        assert_eq!(
            with_creation_identity(caller, || panic!("partial switch ran the operation")),
            Err(lx::Error::EPERM)
        );
        assert_eq!(FsIdentity::current(), nonroot);
        assert_eq!(caps(), no_setuid);
        set_caps(&all);
        let groups = || {
            std::fs::read_to_string("/proc/thread-self/status")
                .unwrap()
                .lines()
                .find(|line| line.starts_with("Groups:"))
                .unwrap()
                .to_owned()
        };
        let original_groups = groups();
        with_creation_identity(caller, || {
            assert_eq!(FsIdentity::current(), caller);
            assert_eq!(groups(), original_groups);
            let inside = caps();
            assert_eq!(inside[0][0], all[0][0] & CREATION_CAPS);
            assert_eq!(inside[1][0], 0);
            for word in 0..2 {
                assert_eq!(&inside[word][1..], &all[word][1..]);
            }
            let created = volume
                .open(
                    Path::new("caller"),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    Some(preserving(0o666)),
                )
                .unwrap();
            let stat = created.fstat().unwrap();
            assert_eq!((stat.uid, stat.gid), (caller.uid, caller.gid));
        })
        .unwrap();
        assert_eq!(FsIdentity::current(), nonroot);
        assert_eq!(caps(), all);
        assert_eq!(
            with_creation_identity(caller, || Err::<(), _>(lx::Error::EIO)),
            Ok(Err(lx::Error::EIO))
        );
        assert!(
            catch_unwind(|| with_creation_identity(caller, || panic!("creation unwind")).unwrap())
                .is_err()
        );
        assert_eq!(FsIdentity::current(), nonroot);
        assert_eq!(caps(), all);
        let mut reduced = all;
        reduced[0][0] &= !CREATION_CAPS;
        set_caps(&reduced);
        with_creation_identity(FsIdentity { uid: 0, gid: 0 }, || {
            assert_eq!(FsIdentity::current(), FsIdentity { uid: 0, gid: 0 });
            assert_eq!(caps()[0][0], 0);
        })
        .unwrap();
        assert_eq!(caps(), reduced);
        set_caps(&all);
        set_identity(original);
        set_caps(&all);
        directory.close().unwrap();
    })
    .join()
    .unwrap();
}

#[test]
#[ignore = "requires filesystem passthrough capabilities"]
fn dropped_fsetid_clears_setid_and_preflight_checks_permitted_caps() {
    ensure_passthrough_capabilities().unwrap();
    std::thread::spawn(|| {
        let before = caps();
        assert_ne!(before[0][0] & CAP_FSETID, 0);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        std::fs::write(&path, b"before").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o6755)).unwrap();
        with_dropped_fsetid(|| {
            let mut expected = before;
            expected[0][0] &= !CAP_FSETID;
            assert_eq!(caps(), expected);
            std::fs::write(&path, b"after").unwrap();
            Err::<(), _>(lx::Error::EIO)
        })
        .unwrap()
        .unwrap_err();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(caps(), before);
        assert!(catch_unwind(|| with_dropped_fsetid(|| panic!("fsetid unwind")).unwrap()).is_err());
        assert_eq!(caps(), before);
        directory.close().unwrap();
        let mut reduced = before;
        reduced.iter_mut().for_each(|word| word[0] = 0);
        set_caps(&reduced);
        ensure_passthrough_capabilities().unwrap();
        assert_eq!(caps(), reduced);
        reduced[0][1] &= !(1 << 3);
        set_caps(&reduced);
        assert_eq!(ensure_passthrough_capabilities(), Err(lx::Error::EPERM));
        assert_eq!(caps(), reduced);
    })
    .join()
    .unwrap();
}

#[test]
#[ignore = "requires filesystem passthrough capabilities"]
fn preserving_mode_keeps_setgid_for_foreign_group_creation() {
    if !child("preserving_mode_keeps_setgid_for_foreign_group_creation") {
        return;
    }
    ensure_passthrough_capabilities().unwrap();
    // SAFETY: This test is re-executed in its own child process.
    unsafe { libc::umask(0o022) };
    let directory = tempfile::tempdir().unwrap();
    std::os::unix::fs::chown(directory.path(), None, Some(4343)).unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o2770)).unwrap();
    let volume = volume(&directory);
    with_creation_identity(
        FsIdentity {
            uid: 4242,
            gid: 5353,
        },
        || {
            let file = volume
                .open(
                    Path::new("file"),
                    libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                    Some(preserving(0o2666)),
                )
                .unwrap();
            let stat = file.fstat().unwrap();
            assert_eq!((stat.gid, stat.mode & 0o7777), (4343, 0o2666));
            let stat = volume
                .mkdir_stat(Path::new("directory"), preserving(0o2777))
                .unwrap();
            assert_eq!((stat.gid, stat.mode & 0o7777), (4343, 0o2777));
            let stat = volume
                .mknod_stat(Path::new("fifo"), preserving(lx::S_IFIFO | 0o2666), 0)
                .unwrap();
            assert_eq!((stat.gid, stat.mode & 0o7777), (4343, 0o2666));
        },
    )
    .unwrap();
    directory.close().unwrap();
}

struct Warnings(Arc<AtomicUsize>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn deny_chmod() {
    let syscalls: &[libc::c_long] = cfg_select! {
        // xtask-fmt allow-target-arch sys-crate
        target_arch = "x86_64" => &[libc::SYS_chmod, libc::SYS_fchmod, libc::SYS_fchmodat, 452],
        _ => &[libc::SYS_fchmod, libc::SYS_fchmodat, 452],
    };
    // Load seccomp_data.nr, then return EPERM for each chmod variant; allow all other calls.
    let mut filter = vec![libc::sock_filter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    }];
    for &number in syscalls {
        filter.push(libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: number.try_into().unwrap(),
        });
        filter.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
        });
    }
    filter.push(libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    });
    let program = libc::sock_fprog {
        len: filter.len().try_into().unwrap(),
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: The filter is copied by the kernel and restricts only this re-executed child thread.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const program
            ),
            0
        );
    }
}

#[test]
#[ignore = "runs the scoped privileged denied-restoration matrix"]
fn denied_restoration_keeps_created_objects_and_reports_actual_attributes() {
    if !child("denied_restoration_keeps_created_objects_and_reports_actual_attributes") {
        return;
    }
    // SAFETY: This test is re-executed in its own child process.
    unsafe { libc::umask(0o022) };
    let directory = tempfile::tempdir().unwrap();
    let volume = volume(&directory);
    let warnings = Arc::new(AtomicUsize::new(0));
    deny_chmod();
    tracing::subscriber::with_default(Warnings(Arc::clone(&warnings)), || {
        let file = volume
            .open(
                Path::new("file"),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
                Some(preserving(0o666)),
            )
            .unwrap();
        let stat = file.fstat().unwrap();
        let actual = volume.lstat(Path::new("file")).unwrap();
        assert_eq!((stat.inode_id, stat.mode), (actual.inode_id, actual.mode));
        assert_eq!(stat.mode & 0o7777, 0o644);
        assert_eq!(warnings.swap(0, Ordering::Relaxed), 1);
        let stat = volume
            .mkdir_stat(Path::new("directory"), preserving(0o777))
            .unwrap();
        assert_eq!(stat, volume.lstat(Path::new("directory")).unwrap().into());
        assert_eq!(stat.mode & 0o7777, 0o755);
        assert_eq!(warnings.swap(0, Ordering::Relaxed), 1);
        let stat = volume
            .mknod_stat(Path::new("fifo"), preserving(lx::S_IFIFO | 0o666), 0)
            .unwrap();
        assert_eq!(stat, volume.lstat(Path::new("fifo")).unwrap().into());
        assert_eq!(stat.mode & 0o7777, 0o644);
        assert_eq!(warnings.swap(0, Ordering::Relaxed), 1);
    });
    directory.close().unwrap();
}
