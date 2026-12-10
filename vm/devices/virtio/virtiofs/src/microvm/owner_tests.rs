// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for performing microVM requests as their guest callers.

use super::owner::CallerIdentity;
use test_with_tracing::test;

#[test]
fn guest_root_is_squashed_to_the_export_root_owner() {
    let identity = CallerIdentity::for_export_root_owner(1000, 1001).unwrap();
    assert_eq!(identity.host_identity(0, 0), (1000, 1001));
    assert_eq!(identity.host_identity(0, 5), (1000, 5));
    assert_eq!(identity.host_identity(4242, 0), (4242, 1001));
    assert_eq!(identity.host_identity(4242, 4343), (4242, 4343));
}

#[test]
fn root_owned_export_roots_are_rejected() {
    for (uid, gid) in [(0, 1000), (1000, 0), (0, 0)] {
        assert!(CallerIdentity::for_export_root_owner(uid, gid).is_err());
    }
}

#[cfg(target_os = "linux")]
pub(super) mod linux {
    use super::super::owner;
    use super::super::owner::CallerIdentity;
    use super::super::owner::OwnerDispatch;
    use super::super::profile::MICROVM_ATTACHMENT_ID;
    use super::super::profile::MicroVmOwnerMode;
    use super::super::profile::MicroVmVirtioFsProfile;
    use super::super::profile::microvm_root_identity;
    use super::super::saved_state::SCHEMA_VERSION;
    use super::super::state::validate_microvm_state;
    use crate::VirtioFs;
    use fuse::Request;
    use fuse::Session;
    use fuse::SessionState;
    use fuse::protocol as wire;
    use fuse::protocol::FUSE_GETATTR;
    use fuse::protocol::FUSE_INIT;
    use fuse::protocol::FUSE_MKDIR;
    use fuse::protocol::FUSE_ROOT_ID;
    use fuse::protocol::fuse_entry_out;
    use fuse::protocol::fuse_getattr_in;
    use fuse::protocol::fuse_in_header;
    use fuse::protocol::fuse_init_in;
    use fuse::protocol::fuse_mkdir_in;
    use fuse::protocol::fuse_out_header;
    use lxutil::FsIdentity;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tempfile::TempDir;
    use test_with_tracing::test;
    use zerocopy::FromBytes;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    const EACCES: i32 = -13;
    const EPERM: i32 = -1;

    /// The export root owner when the tests run as root, which caller
    /// ownership refuses as an owner.
    const ROOT_RUN_OWNER: u32 = 65533;

    fn profile(root: &Path, owner_mode: MicroVmOwnerMode) -> MicroVmVirtioFsProfile {
        MicroVmVirtioFsProfile::from_attachment(
            MICROVM_ATTACHMENT_ID.to_owned(),
            microvm_root_identity(root).unwrap(),
            false,
            Vec::new(),
        )
        .unwrap()
        .with_owner_mode(owner_mode)
        .unwrap()
    }

    /// Creates a world-writable export root that root does not own.
    fn export_root() -> TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        if FsIdentity::current().uid == 0 {
            std::os::unix::fs::chown(directory.path(), Some(ROOT_RUN_OWNER), Some(ROOT_RUN_OWNER))
                .unwrap();
        }
        directory
    }

    fn owner(path: &Path) -> (u32, u32) {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        (metadata.uid(), metadata.gid())
    }

    fn vmm() -> (u32, u32) {
        let current = FsIdentity::current();
        (current.uid, current.gid)
    }

    /// Returns whether the calling thread has supplementary groups other than
    /// its filesystem GID, which an unprivileged VMM cannot drop.
    fn has_other_groups() -> bool {
        let gid = FsIdentity::current().gid;
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let groups = status
            .lines()
            .find_map(|line| line.strip_prefix("Groups:"))
            .unwrap();
        groups
            .split_whitespace()
            .any(|group| group.parse::<u32>().unwrap() != gid)
    }

    /// Runs `test` without effective capabilities, as an unprivileged VMM does,
    /// even if the tests run as root.
    fn unprivileged<T>(test: impl FnOnce() -> T) -> T {
        let mut test = Some(test);
        // Keeping the current identity clears the capabilities and the other
        // supplementary groups. Only a thread without CAP_SETGID, which is
        // already unprivileged, fails to drop those groups.
        match lxutil::with_fs_identity(FsIdentity::current(), || test.take().unwrap()()) {
            Ok(result) => result,
            Err(_) => test.take().unwrap()(),
        }
    }

    /// Records the host identities that `dispatch_with` assumes, performing
    /// each request as the test's own identity.
    #[derive(Default)]
    struct Recorder(Vec<(u32, u32)>);

    impl Recorder {
        fn run_as(&mut self) -> impl FnOnce(u32, u32, &mut dyn FnMut()) -> lx::Result<()> + '_ {
            |uid, gid, operation| {
                self.0.push((uid, gid));
                operation();
                Ok(())
            }
        }
    }

    #[derive(Default)]
    struct Reply(Vec<u8>);

    impl fuse::ReplySender for Reply {
        fn send(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<()> {
            self.0.clear();
            for buf in bufs {
                self.0.extend_from_slice(buf);
            }
            Ok(())
        }
    }

    /// A mounted microVM share whose requests are dispatched the way the
    /// virtio-fs worker dispatches them.
    struct Share {
        directory: TempDir,
        session: Arc<Session>,
        fs: VirtioFs,
        owner_dispatch: Option<OwnerDispatch>,
        next_unique: u64,
    }

    impl Share {
        fn new(owner_mode: MicroVmOwnerMode) -> Self {
            let directory = export_root();
            Self::from_directory(owner_mode, directory)
        }

        fn from_directory(owner_mode: MicroVmOwnerMode, directory: TempDir) -> Self {
            let fs = VirtioFs::new_microvm(directory.path(), profile(directory.path(), owner_mode))
                .unwrap();
            let mut share = Self {
                session: Arc::new(Session::new(fs.clone())),
                owner_dispatch: fs.owner_dispatch(),
                fs,
                directory,
                next_unique: 1,
            };
            // Negotiation never accesses host files, so it never runs as its
            // caller, and any caller may mount.
            let mut init = fuse_init_in::new_zeroed();
            init.major = 7;
            init.minor = 31;
            if owner_mode == MicroVmOwnerMode::Passthrough {
                init.flags = fuse::protocol::FUSE_HANDLE_KILLPRIV_V2;
            }
            let foreign = share.foreign();
            let (error, _) = share.send_with(
                FUSE_INIT,
                FUSE_ROOT_ID,
                foreign,
                init.as_bytes(),
                |_, _, _| unreachable!("negotiation never runs as its caller"),
            );
            assert_eq!(error, 0);
            share
        }

        fn privileged() -> Self {
            let directory = TempDir::new_in(privileged_root()).unwrap();
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o777))
                .unwrap();
            Self::from_directory(MicroVmOwnerMode::Passthrough, directory)
        }

        fn close(self) {
            let Self {
                directory,
                session,
                fs,
                ..
            } = self;
            drop(session);
            drop(fs);
            directory.close().unwrap();
        }

        fn create(
            &mut self,
            name: &str,
            caller: (u32, u32),
            flags: i32,
            mode: u32,
        ) -> lx::Result<(u64, u64, u32)> {
            let (error, payload) = self.send(
                wire::FUSE_CREATE,
                FUSE_ROOT_ID,
                caller,
                &create_body(name, flags, mode),
            );
            create_result(error, &payload)
        }

        fn release(&mut self, node: u64, handle: u64) {
            let arg = wire::fuse_release_in {
                fh: handle,
                ..FromZeros::new_zeroed()
            };
            assert_eq!(
                self.send(wire::FUSE_RELEASE, node, (0, 0), arg.as_bytes())
                    .0,
                0
            );
        }

        fn open_file(&mut self, node: u64, flags: i32, kill: bool) -> (i32, u64) {
            let arg = wire::fuse_open_in {
                flags: flags as u32,
                open_flags: if kill {
                    wire::FUSE_OPEN_KILL_SUIDGID
                } else {
                    0
                },
            };
            let (error, payload) = self.send(wire::FUSE_OPEN, node, (0, 0), arg.as_bytes());
            let handle = if error == 0 {
                wire::fuse_open_out::read_from_bytes(&payload).unwrap().fh
            } else {
                0
            };
            (error, handle)
        }

        fn write_bytes(&mut self, node: u64, handle: u64, kill: bool, data: &[u8]) {
            let arg = wire::fuse_write_in {
                fh: handle,
                size: data.len() as u32,
                write_flags: if kill { wire::FUSE_WRITE_KILL_PRIV } else { 0 },
                ..FromZeros::new_zeroed()
            };
            let body = [arg.as_bytes(), data].concat();
            let (error, payload) = self.send(wire::FUSE_WRITE, node, (0, 0), &body);
            assert_eq!(error, 0);
            assert_eq!(
                wire::fuse_write_out::read_from_bytes(&payload)
                    .unwrap()
                    .size as usize,
                data.len()
            );
        }

        /// Returns an identity that is neither the VMM's nor the export root
        /// owner's.
        fn foreign(&self) -> (u32, u32) {
            let taken = [vmm(), self.root_owner()];
            let mut candidate = (4242, 4343);
            while taken
                .iter()
                .any(|&(uid, gid)| uid == candidate.0 || gid == candidate.1)
            {
                candidate = (candidate.0 + 2, candidate.1 + 2);
            }
            candidate
        }

        fn root_owner(&self) -> (u32, u32) {
            owner(self.directory.path())
        }

        fn owner(&self, name: &str) -> (u32, u32) {
            owner(&self.directory.path().join(name))
        }

        /// Sends one request and returns the reply's error and payload.
        fn send(
            &mut self,
            opcode: u32,
            node_id: u64,
            caller: (u32, u32),
            body: &[u8],
        ) -> (i32, Vec<u8>) {
            self.exchange(
                opcode,
                node_id,
                caller,
                body,
                |identity, session, request, reply| {
                    owner::dispatch(identity, session, request, reply, None);
                },
            )
        }

        /// Sends one request like [`Self::send`], but performs a request that
        /// runs as its caller through `run_as`.
        fn send_with(
            &mut self,
            opcode: u32,
            node_id: u64,
            caller: (u32, u32),
            body: &[u8],
            run_as: impl FnOnce(u32, u32, &mut dyn FnMut()) -> lx::Result<()>,
        ) -> (i32, Vec<u8>) {
            self.exchange(
                opcode,
                node_id,
                caller,
                body,
                |identity, session, request, reply| {
                    owner::dispatch_with(identity, session, request, reply, None, run_as);
                },
            )
        }

        fn exchange(
            &mut self,
            opcode: u32,
            node_id: u64,
            (uid, gid): (u32, u32),
            body: &[u8],
            dispatch: impl FnOnce(Option<&OwnerDispatch>, &Session, Request, &mut Reply),
        ) -> (i32, Vec<u8>) {
            let header = fuse_in_header {
                len: (size_of::<fuse_in_header>() + body.len()) as u32,
                opcode,
                unique: self.next_unique,
                nodeid: node_id,
                uid,
                gid,
                pid: 1,
                padding: 0,
            };
            self.next_unique += 1;
            let mut bytes = header.as_bytes().to_vec();
            bytes.extend_from_slice(body);
            let mut reply = Reply::default();
            dispatch(
                self.owner_dispatch.as_ref(),
                &self.session,
                Request::new(bytes.as_slice()).unwrap(),
                &mut reply,
            );
            let (header, payload) = fuse_out_header::read_from_prefix(&reply.0).unwrap();
            (header.error, payload.to_vec())
        }

        /// Creates the directory `name` in `parent` as `caller` and returns
        /// the reply's error and the new node ID.
        fn mkdir(&mut self, parent: u64, name: &str, caller: (u32, u32)) -> (i32, u64) {
            let (error, payload) = self.send(FUSE_MKDIR, parent, caller, &mkdir_body(name));
            (error, entry_node_id(error, &payload))
        }

        /// Creates a directory like [`Self::mkdir`], but performs the request
        /// through `run_as`.
        fn mkdir_with(
            &mut self,
            parent: u64,
            name: &str,
            caller: (u32, u32),
            run_as: impl FnOnce(u32, u32, &mut dyn FnMut()) -> lx::Result<()>,
        ) -> (i32, u64) {
            let (error, payload) =
                self.send_with(FUSE_MKDIR, parent, caller, &mkdir_body(name), run_as);
            (error, entry_node_id(error, &payload))
        }

        fn getattr(&mut self, node_id: u64, caller: (u32, u32)) -> i32 {
            let arg = fuse_getattr_in::new_zeroed();
            self.send(FUSE_GETATTR, node_id, caller, arg.as_bytes()).0
        }
    }

    fn mkdir_body(name: &str) -> Vec<u8> {
        let mut body = fuse_mkdir_in {
            mode: 0o755,
            umask: 0,
        }
        .as_bytes()
        .to_vec();
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body
    }

    fn entry_node_id(error: i32, payload: &[u8]) -> u64 {
        if error == 0 {
            fuse_entry_out::read_from_prefix(payload).unwrap().0.nodeid
        } else {
            0
        }
    }

    #[test]
    fn requests_run_as_their_callers_with_guest_root_squashed() {
        let mut share = Share::new(MicroVmOwnerMode::Caller);
        let foreign = share.foreign();
        // Only a privileged process can create an export root that neither it
        // nor `foreign` owns, so map guest root to such an owner directly.
        let mut owner = (foreign.0 + 1, foreign.1 + 1);
        while owner.0 == vmm().0 || owner.1 == vmm().1 {
            owner = (owner.0 + 2, owner.1 + 2);
        }
        share.owner_dispatch = Some(OwnerDispatch::Caller(
            CallerIdentity::for_export_root_owner(owner.0, owner.1).unwrap(),
        ));
        for (name, caller, expected) in [
            ("root", (0, 0), owner),
            ("root-user", (0, foreign.1), (owner.0, foreign.1)),
            ("root-group", (foreign.0, 0), (foreign.0, owner.1)),
            ("foreign", foreign, foreign),
        ] {
            let mut recorder = Recorder::default();
            let (error, _) = share.mkdir_with(FUSE_ROOT_ID, name, caller, recorder.run_as());
            assert_eq!(error, 0, "{name}");
            assert_eq!(recorder.0, [expected], "{name}");
        }

        // A request that cannot run as its caller fails without being
        // performed.
        let (error, _) = share.mkdir_with(FUSE_ROOT_ID, "denied", foreign, |_, _, _| {
            Err(lx::Error::EPERM)
        });
        assert_eq!(error, EPERM);
        assert!(!share.directory.path().join("denied").exists());
    }

    #[test]
    fn guest_root_creates_entries_as_the_export_root_owner() {
        let mut share = Share::new(MicroVmOwnerMode::Caller);
        let (uid, gid) = share.root_owner();
        if lxutil::with_fs_identity(FsIdentity { uid, gid }, || ()).is_err() {
            // An unprivileged VMM with other supplementary groups cannot drop
            // them, so even guest root fails closed.
            assert_eq!(share.mkdir(FUSE_ROOT_ID, "root", (0, 0)).0, EPERM);
            assert!(!share.directory.path().join("root").exists());
            return;
        }
        let (error, directory) = share.mkdir(FUSE_ROOT_ID, "root", (0, 0));
        assert_eq!(error, 0);
        let (error, _) = share.mkdir(directory, "nested", (0, 0));
        assert_eq!(error, 0);
        assert_eq!(share.owner("root"), share.root_owner());
        assert_eq!(share.owner("root/nested"), share.root_owner());
    }

    #[test]
    fn callers_with_the_vmm_identity_need_no_privilege_without_other_groups() {
        // Root cannot own an export root that caller ownership accepts.
        if FsIdentity::current().uid == 0 {
            return;
        }
        let mut share = Share::new(MicroVmOwnerMode::Caller);
        assert_eq!(share.root_owner(), vmm());
        unprivileged(|| {
            if has_other_groups() {
                // An unprivileged VMM cannot drop its other supplementary
                // groups, so even callers with its identity fail closed.
                assert_eq!(share.mkdir(FUSE_ROOT_ID, "root", (0, 0)).0, EPERM);
                assert_eq!(share.mkdir(FUSE_ROOT_ID, "vmm", vmm()).0, EPERM);
                assert!(!share.directory.path().join("root").exists());
                assert!(!share.directory.path().join("vmm").exists());
            } else {
                assert_eq!(share.mkdir(FUSE_ROOT_ID, "root", (0, 0)).0, 0);
                assert_eq!(share.mkdir(FUSE_ROOT_ID, "vmm", vmm()).0, 0);
                assert_eq!(share.owner("root"), vmm());
                assert_eq!(share.owner("vmm"), vmm());
            }
        });
    }

    #[test]
    fn foreign_callers_fail_closed_without_privilege() {
        let mut share = Share::new(MicroVmOwnerMode::Caller);
        let foreign = share.foreign();
        let identity = FsIdentity::current();
        unprivileged(|| {
            assert_eq!(share.getattr(FUSE_ROOT_ID, foreign), EPERM);
            assert_eq!(share.mkdir(FUSE_ROOT_ID, "foreign", foreign).0, EPERM);
            assert_eq!(FsIdentity::current(), identity);
        });
        assert!(!share.directory.path().join("foreign").exists());
    }

    #[test]
    fn vmm_mode_performs_every_request_as_the_vmm() {
        let mut share = Share::new(MicroVmOwnerMode::Vmm);
        assert!(share.owner_dispatch.is_none());
        let foreign = share.foreign();
        assert_eq!(share.mkdir(FUSE_ROOT_ID, "foreign", foreign).0, 0);
        assert_eq!(share.owner("foreign"), vmm());
    }

    #[test]
    fn root_owned_export_root_is_rejected() {
        let root = Path::new("/");
        if owner(root) != (0, 0) {
            return;
        }
        let error = VirtioFs::new_microvm(root, profile(root, MicroVmOwnerMode::Caller))
            .err()
            .unwrap();
        assert!(error.to_string().contains("must not be UID 0 or GID 0"));
        VirtioFs::new_microvm(root, profile(root, MicroVmOwnerMode::Vmm)).unwrap();
    }

    #[test]
    fn saved_state_requires_the_same_owner_mode() {
        let directory = export_root();
        let caller = profile(directory.path(), MicroVmOwnerMode::Caller);
        let vmm = profile(directory.path(), MicroVmOwnerMode::Vmm);
        for (saved, other) in [(&caller, &vmm), (&vmm, &caller)] {
            let state = VirtioFs::new_microvm(directory.path(), saved.clone())
                .unwrap()
                .save_microvm_state(saved, SessionState::default())
                .unwrap();
            let caller_owned = saved.owner_mode() == MicroVmOwnerMode::Caller;
            assert_eq!(state.owner_mode, u32::from(caller_owned));
            assert_eq!(state.schema_version, SCHEMA_VERSION);
            validate_microvm_state(&state, saved).unwrap();
            assert!(validate_microvm_state(&state, other).is_err());
        }
    }

    /// Run with `CAP_SETUID` and `CAP_SETGID`, for example as root.
    #[test]
    #[ignore = "requires CAP_SETUID and CAP_SETGID"]
    fn foreign_callers_own_what_they_create_with_privilege() {
        let mut share = Share::new(MicroVmOwnerMode::Caller);
        let caller = share.foreign();
        let (error, directory) = share.mkdir(FUSE_ROOT_ID, "workload", caller);
        assert_eq!(error, 0, "run with CAP_SETUID and CAP_SETGID");
        // The caller can populate the directory that it created.
        assert_eq!(share.mkdir(directory, "nested", caller).0, 0);
        assert_eq!(share.owner("workload"), caller);
        assert_eq!(share.owner("workload/nested"), caller);

        // Host permissions apply to the caller, without the VMM's capabilities.
        let intruder = (caller.0 + 1, caller.1 + 1);
        assert_eq!(share.mkdir(directory, "intruder", intruder).0, EACCES);
        // Guest root is squashed to the export root owner, never host root.
        assert_eq!(share.mkdir(FUSE_ROOT_ID, "root", (0, 0)).0, 0);
        assert_eq!(share.owner("root"), share.root_owner());

        let (uid, gid) = caller;
        let workload = share.directory.path().join("workload");
        lxutil::with_fs_identity(FsIdentity { uid, gid }, || {
            std::fs::remove_dir_all(workload)
        })
        .unwrap()
        .unwrap();
    }

    fn create_body(name: &str, flags: i32, mode: u32) -> Vec<u8> {
        let arg = wire::fuse_create_in {
            flags: flags as u32,
            mode,
            umask: 0,
            open_flags: 0,
        };
        [arg.as_bytes(), name.as_bytes(), &[0]].concat()
    }

    fn create_result(error: i32, payload: &[u8]) -> lx::Result<(u64, u64, u32)> {
        if error != 0 {
            assert!(payload.is_empty());
            return Err(lx::Error::from_lx(-error));
        }
        let (entry, rest) = fuse_entry_out::read_from_prefix(payload).unwrap();
        let opened = wire::fuse_open_out::read_from_bytes(rest).unwrap();
        assert_eq!((entry.entry_valid, entry.attr_valid), (0, 0));
        Ok((entry.nodeid, opened.fh, opened.open_flags))
    }

    pub(in crate::microvm) fn initialized_session(fs: &VirtioFs, flags: u32) -> (Session, i32) {
        let session = Session::new(fs.clone());
        let arg = fuse_init_in {
            major: wire::FUSE_KERNEL_VERSION,
            minor: wire::FUSE_KERNEL_MINOR_VERSION,
            flags,
            ..FromZeros::new_zeroed()
        };
        let header = fuse_in_header {
            len: (size_of::<fuse_in_header>() + size_of::<fuse_init_in>()) as u32,
            opcode: FUSE_INIT,
            unique: 1,
            nodeid: FUSE_ROOT_ID,
            uid: 0,
            gid: 0,
            pid: 1,
            padding: 0,
        };
        let bytes = [header.as_bytes(), arg.as_bytes()].concat();
        let mut reply = Reply::default();
        owner::dispatch(
            fs.owner_dispatch().as_ref(),
            &session,
            Request::new(bytes.as_slice()).unwrap(),
            &mut reply,
            None,
        );
        let (out, _) = fuse_out_header::read_from_prefix(&reply.0).unwrap();
        (session, out.error)
    }

    pub(in crate::microvm) fn privileged_root() -> PathBuf {
        assert_eq!(
            FsIdentity::current().uid,
            0,
            "requires the scoped privileged runner"
        );
        lxutil::ensure_passthrough_capabilities().unwrap();
        let root = PathBuf::from(
            std::env::var_os("VIRTIOFS_TEST_ROOT")
                .expect("requires a task-owned filesystem fixture"),
        );
        assert!(root.is_absolute());
        assert!(std::fs::symlink_metadata(&root).unwrap().is_dir());
        let expected = std::env::var("VIRTIOFS_TEST_FS_KIND").unwrap();
        assert!(["ext4", "xfs", "tmpfs", "overlay"].contains(&expected.as_str()));
        let result = std::process::Command::new("findmnt")
            .args(["-rn", "-o", "FSTYPE", "--target"])
            .arg(&root)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(String::from_utf8(result.stdout).unwrap().trim(), expected);
        eprintln!("PASSTHROUGH_FILESYSTEM={expected} ROOT={}", root.display());
        root
    }

    #[test]
    fn passthrough_dispatch_switches_only_creation_opcodes_without_squashing() {
        let mut share = Share::new(MicroVmOwnerMode::Passthrough);
        let mkdir = mkdir_body("directory");
        let mknod = [
            wire::fuse_mknod_in {
                mode: lx::S_IFIFO | 0o666,
                ..FromZeros::new_zeroed()
            }
            .as_bytes(),
            b"fifo\0",
        ]
        .concat();
        let create = create_body("file", lx::O_RDWR, 0o666);
        let symlink = b"link\0file\0".to_vec();
        let getattr = fuse_getattr_in::new_zeroed().as_bytes().to_vec();
        let open = wire::fuse_open_in {
            flags: lx::O_RDONLY as u32,
            open_flags: 0,
        }
        .as_bytes()
        .to_vec();
        let release = wire::fuse_release_in::new_zeroed().as_bytes().to_vec();
        for (opcode, body, creation) in [
            (FUSE_MKDIR, mkdir, true),
            (wire::FUSE_MKNOD, mknod, true),
            (wire::FUSE_CREATE, create, true),
            (wire::FUSE_SYMLINK, symlink, true),
            (FUSE_GETATTR, getattr, false),
            (wire::FUSE_OPEN, open, false),
            (wire::FUSE_RELEASE, release, false),
        ] {
            let mut observed = Vec::new();
            share.send_with(
                opcode,
                FUSE_ROOT_ID,
                (0, 0),
                &body,
                |uid, gid, operation| {
                    observed.push((uid, gid));
                    // The recorder keeps the test identity, but never bypasses the creation cap guard.
                    lxutil::with_creation_identity(FsIdentity::current(), operation)
                },
            );
            assert_eq!(observed, if creation { vec![(0, 0)] } else { Vec::new() });
        }
        share.close();
    }

    #[test]
    fn passthrough_refuses_a_guest_without_killpriv_v2_and_can_retry() {
        let directory = export_root();
        let p = profile(directory.path(), MicroVmOwnerMode::Passthrough);
        let fs = VirtioFs::new_microvm(directory.path(), p.clone()).unwrap();
        let (session, error) = initialized_session(&fs, 0);
        assert_eq!(error, -lx::Error::EIO.value());
        assert!(!session.is_initialized());
        assert_eq!(session.save_state(), SessionState::default());
        let state = fs.save_microvm_state(&p, session.save_state()).unwrap();
        assert!(!state.negotiation.initialized);
        let (retry, error) = initialized_session(&fs, wire::FUSE_HANDLE_KILLPRIV_V2);
        assert_eq!(error, 0);
        assert!(retry.is_initialized());
        assert!(fs.get_inode(FUSE_ROOT_ID).is_ok());
        drop(retry);
        drop(session);
        drop(fs);
        directory.close().unwrap();
    }

    #[test]
    fn passthrough_keeps_zero_timeouts_direct_io_and_exposes_only_allowed_xattrs() {
        use fuse::Fuse;
        let mut share = Share::new(MicroVmOwnerMode::Passthrough);
        // This direct test call uses the same creation guard without needing a foreign UID.
        let request = super::super::policy_tests::request(FUSE_ROOT_ID);
        let create = wire::fuse_create_in {
            flags: lx::O_RDWR as u32,
            mode: 0o666,
            umask: 0,
            open_flags: 0,
        };
        let created = lxutil::with_creation_identity(FsIdentity::current(), || {
            share.fs.create(&request, "file".as_ref(), &create)
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            (
                created.entry.entry_valid,
                created.entry.entry_valid_nsec,
                created.entry.attr_valid,
                created.entry.attr_valid_nsec
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(
            created.open.open_flags & wire::FOPEN_DIRECT_IO,
            wire::FOPEN_DIRECT_IO
        );
        let node = created.entry.nodeid;
        let request = super::super::policy_tests::request(node);
        for attr in ["trusted.hidden", "trusted.other"] {
            assert_eq!(
                share.fs.get_xattr(&request, attr.as_ref(), 16).unwrap_err(),
                lx::Error::EPERM
            );
            assert_eq!(
                share
                    .fs
                    .get_xattr_size(&request, attr.as_ref())
                    .unwrap_err(),
                lx::Error::EPERM
            );
            assert_eq!(
                share
                    .fs
                    .set_xattr(&request, attr.as_ref(), b"value", 0)
                    .unwrap_err(),
                lx::Error::EPERM
            );
            assert_eq!(
                share.fs.remove_xattr(&request, attr.as_ref()).unwrap_err(),
                lx::Error::EPERM
            );
        }
        let initial_size = share.fs.list_xattr_size(&request).unwrap();
        assert_eq!(
            share.fs.list_xattr(&request, initial_size).unwrap().len(),
            initial_size as usize
        );
        eprintln!("PASSTHROUGH_INITIAL_FILTERED_XATTR_BYTES={initial_size}");
        share
            .fs
            .set_xattr(&request, "user.trusted.visible".as_ref(), b"value", 0)
            .unwrap();
        assert_eq!(
            share
                .fs
                .get_xattr(&request, "user.trusted.visible".as_ref(), 5)
                .unwrap(),
            b"value"
        );
        let size = share.fs.list_xattr_size(&request).unwrap();
        let list = share.fs.list_xattr(&request, size).unwrap();
        assert_eq!(list.len(), size as usize);
        assert!(
            list.split(|&b| b == 0)
                .any(|n| n == b"user.trusted.visible")
        );
        assert_eq!(
            share.fs.list_xattr(&request, size - 1).unwrap_err(),
            lx::Error::ERANGE
        );
        share.release(node, created.open.fh);
        share.close();
    }

    #[test]
    #[ignore = "requires root and a private ext4/XFS/tmpfs/overlayfs fixture"]
    fn passthrough_privileged_filesystem_matrix() {
        let mut share = Share::privileged();
        let caller = (4242, 4343);
        let (node, handle, _) = share.create("file", caller, lx::O_RDWR, 0o666).unwrap();
        assert_eq!(share.owner("file"), caller);
        let (root_node, root_handle, _) = share
            .create("root-owned", (0, 0), lx::O_RDWR, 0o600)
            .unwrap();
        assert_eq!(share.owner("root-owned"), (0, 0));
        share.release(root_node, root_handle);
        share.write_bytes(node, handle, false, b"data");
        let update = wire::fuse_setattr_in {
            valid: wire::FATTR_MODE | wire::FATTR_UID | wire::FATTR_GID,
            mode: 0o600,
            uid: 5252,
            gid: 5353,
            ..FromZeros::new_zeroed()
        };
        assert_eq!(
            share
                .send(wire::FUSE_SETATTR, node, (0, 0), update.as_bytes())
                .0,
            0
        );
        assert_eq!(share.owner("file"), (5252, 5353));
        let (error, reader) = share.open_file(node, lx::O_RDONLY, false);
        assert_eq!(error, 0);
        let read = wire::fuse_read_in {
            fh: reader,
            size: 4,
            ..FromZeros::new_zeroed()
        };
        let (error, data) = share.send(wire::FUSE_READ, node, (0, 0), read.as_bytes());
        assert_eq!(error, 0);
        assert_eq!(data, b"data");
        share.release(node, reader);
        let fifo = [
            wire::fuse_mknod_in {
                mode: lx::S_IFIFO | 0o666,
                ..FromZeros::new_zeroed()
            }
            .as_bytes(),
            b"fifo\0",
        ]
        .concat();
        for (opcode, name, body) in [
            (FUSE_MKDIR, "directory", mkdir_body("directory")),
            (wire::FUSE_MKNOD, "fifo", fifo),
            (wire::FUSE_SYMLINK, "link", b"link\0file\0".to_vec()),
        ] {
            assert_eq!(
                share.send(opcode, FUSE_ROOT_ID, caller, &body).0,
                0,
                "{name}"
            );
            assert_eq!(share.owner(name), caller, "{name}");
        }

        let volume = lxutil::LxVolume::new(share.directory.path()).unwrap();
        for name in ["trusted.hidden", "user.visible", "user.trusted.visible"] {
            volume.set_xattr("file", name, b"value", 0).unwrap();
        }
        let mut raw = vec![0; volume.list_xattr("file", None).unwrap()];
        let size = volume.list_xattr("file", Some(&mut raw)).unwrap();
        raw.truncate(size);
        assert!(raw.split(|&b| b == 0).any(|n| n == b"trusted.hidden"));
        let query = wire::fuse_getxattr_in::new_zeroed();
        let (error, payload) = share.send(wire::FUSE_LISTXATTR, node, (0, 0), query.as_bytes());
        assert_eq!(error, 0);
        let filtered_size = wire::fuse_getxattr_out::read_from_bytes(&payload)
            .unwrap()
            .size;
        let query = wire::fuse_getxattr_in {
            size: filtered_size,
            ..FromZeros::new_zeroed()
        };
        let (error, list) = share.send(wire::FUSE_LISTXATTR, node, (0, 0), query.as_bytes());
        assert_eq!(error, 0);
        assert_eq!(list.len(), filtered_size as usize);
        assert!(list.len() < raw.len());
        assert!(!list.split(|&b| b == 0).any(|n| n.starts_with(b"trusted.")));
        for name in [
            b"user.visible".as_slice(),
            b"user.trusted.visible".as_slice(),
        ] {
            assert!(list.split(|&b| b == 0).any(|n| n == name));
        }
        let query = wire::fuse_getxattr_in {
            size: filtered_size - 1,
            ..FromZeros::new_zeroed()
        };
        let (error, payload) = share.send(wire::FUSE_LISTXATTR, node, (0, 0), query.as_bytes());
        assert_eq!(error, -lx::Error::ERANGE.value());
        assert!(payload.is_empty());
        for size in [0, 32] {
            let body = [
                wire::fuse_getxattr_in {
                    size,
                    ..FromZeros::new_zeroed()
                }
                .as_bytes(),
                b"trusted.hidden\0",
            ]
            .concat();
            assert_eq!(
                share.send(wire::FUSE_GETXATTR, node, (0, 0), &body).0,
                -lx::Error::EPERM.value()
            );
        }
        let body = [
            wire::fuse_setxattr_in { size: 5, flags: 0 }.as_bytes(),
            b"trusted.hidden\0",
            b"other",
        ]
        .concat();
        assert_eq!(
            share.send(wire::FUSE_SETXATTR, node, (0, 0), &body).0,
            -lx::Error::EPERM.value()
        );
        assert_eq!(
            share
                .send(wire::FUSE_REMOVEXATTR, node, (0, 0), b"trusted.hidden\0")
                .0,
            -lx::Error::EPERM.value()
        );
        assert_eq!(volume.get_xattr("file", "trusted.hidden", None).unwrap(), 5);
        share.release(node, handle);
        drop(volume);
        share.close();
    }

    #[test]
    #[ignore = "requires root and a private ext4/XFS/tmpfs/overlayfs fixture"]
    fn passthrough_privileged_exclusive_create_races() {
        let mut share = Share::privileged();
        let caller = (4242, 4343);
        let (node, handle, _) = share.create("existing", caller, lx::O_RDWR, 0o666).unwrap();
        share.write_bytes(node, handle, false, b"unchanged");
        let before = std::fs::metadata(share.directory.path().join("existing")).unwrap();
        assert_eq!(
            share
                .create("existing", caller, lx::O_RDWR | lx::O_TRUNC, 0o777)
                .unwrap_err(),
            lx::Error::EEXIST
        );
        let after = std::fs::metadata(share.directory.path().join("existing")).unwrap();
        assert_eq!(
            (after.ino(), after.uid(), after.gid(), after.mode()),
            (before.ino(), before.uid(), before.gid(), before.mode())
        );
        assert_eq!(
            std::fs::read(share.directory.path().join("existing")).unwrap(),
            b"unchanged"
        );
        share.release(node, handle);
        for iteration in 0..24 {
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut workers = Vec::new();
            for index in 0..2 {
                let session = Arc::clone(&share.session);
                let barrier = Arc::clone(&barrier);
                let body = create_body(
                    &format!("race-{iteration}"),
                    lx::O_RDWR | lx::O_TRUNC,
                    0o666,
                );
                workers.push(std::thread::spawn(move || {
                    let header = fuse_in_header {
                        len: (size_of::<fuse_in_header>() + body.len()) as u32,
                        opcode: wire::FUSE_CREATE,
                        unique: 1000 + iteration * 2 + index,
                        nodeid: FUSE_ROOT_ID,
                        uid: 4242 + index as u32,
                        gid: 4343,
                        pid: 1,
                        padding: 0,
                    };
                    let bytes = [header.as_bytes(), body.as_slice()].concat();
                    let mut reply = Reply::default();
                    barrier.wait();
                    owner::dispatch(
                        Some(&OwnerDispatch::Passthrough),
                        &session,
                        Request::new(bytes.as_slice()).unwrap(),
                        &mut reply,
                        None,
                    );
                    let (out, payload) = fuse_out_header::read_from_prefix(&reply.0).unwrap();
                    create_result(out.error, payload)
                }));
            }
            let results = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            assert_eq!(
                results
                    .iter()
                    .filter(|result| matches!(result, Err(error) if *error == lx::Error::EEXIST))
                    .count(),
                1
            );
            for (node, handle, _) in results.into_iter().flatten() {
                share.release(node, handle);
            }
        }
        let p = profile(share.directory.path(), MicroVmOwnerMode::Passthrough);
        let state = share
            .fs
            .save_microvm_state(&p, share.session.save_state())
            .unwrap();
        assert!(state.handles.is_empty());
        assert_eq!(state.inodes.len(), 26);
        share.close();
    }

    #[test]
    #[ignore = "requires root and a private ext4/XFS/tmpfs/overlayfs fixture"]
    fn passthrough_privileged_umask022_and_default_acl() {
        const CHILD: &str = "VIRTIOFS_TEST_UMASK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            privileged_root();
            let output = std::process::Command::new("sh")
                .args(["-c", "umask 022; exec \"$@\"", "virtiofs-umask"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "microvm::owner_tests::linux::passthrough_privileged_umask022_and_default_acl",
                    "--ignored",
                    "--nocapture",
                ])
                .env(CHILD, "1")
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
                String::from_utf8_lossy(&output.stdout).contains("PASSTHROUGH_UMASK_CHILD_RAN")
            );
            return;
        }
        println!("PASSTHROUGH_UMASK_CHILD_RAN");
        let mut share = Share::privileged();
        std::os::unix::fs::chown(share.directory.path(), None, Some(4343)).unwrap();
        std::fs::set_permissions(
            share.directory.path(),
            std::fs::Permissions::from_mode(0o2777),
        )
        .unwrap();
        let caller = (4242, 5353);
        let (node, handle, _) = share.create("file", caller, lx::O_RDWR, 0o2666).unwrap();
        let metadata = std::fs::metadata(share.directory.path().join("file")).unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
            (4242, 4343, 0o2666)
        );
        let mkdir = fuse_mkdir_in {
            mode: 0o777,
            umask: 0,
        };
        let body = [mkdir.as_bytes(), b"directory\0"].concat();
        assert_eq!(share.send(FUSE_MKDIR, FUSE_ROOT_ID, caller, &body).0, 0);
        let metadata = std::fs::metadata(share.directory.path().join("directory")).unwrap();
        assert_eq!((metadata.gid(), metadata.mode() & 0o7777), (4343, 0o2777));
        let body = [
            wire::fuse_mknod_in {
                mode: lx::S_IFIFO | 0o2666,
                ..FromZeros::new_zeroed()
            }
            .as_bytes(),
            b"fifo\0",
        ]
        .concat();
        assert_eq!(
            share.send(wire::FUSE_MKNOD, FUSE_ROOT_ID, caller, &body).0,
            0
        );
        assert_eq!(
            std::fs::symlink_metadata(share.directory.path().join("fifo"))
                .unwrap()
                .mode()
                & 0o7777,
            0o2666
        );
        let acl_body = [mkdir.as_bytes(), b"acl\0"].concat();
        let (error, payload) = share.send(FUSE_MKDIR, FUSE_ROOT_ID, caller, &acl_body);
        assert_eq!(error, 0);
        let acl_node = entry_node_id(error, &payload);
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (1u16, 7u16, u32::MAX),
            (2, 6, 65530),
            (4, 5, u32::MAX),
            (16, 5, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&permissions.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        let volume = lxutil::LxVolume::new(share.directory.path()).unwrap();
        volume
            .set_xattr("acl", "system.posix_acl_default", &acl, 0)
            .unwrap();
        let (error, payload) = share.send(
            wire::FUSE_CREATE,
            acl_node,
            caller,
            &create_body("file", lx::O_RDWR, 0o666),
        );
        let (acl_file, acl_handle, _) = create_result(error, &payload).unwrap();
        assert_eq!(
            std::fs::metadata(share.directory.path().join("acl/file"))
                .unwrap()
                .mode()
                & 0o777,
            0o640
        );
        let body = [mkdir.as_bytes(), b"child\0"].concat();
        assert_eq!(share.send(FUSE_MKDIR, acl_node, caller, &body).0, 0);
        assert_eq!(
            std::fs::metadata(share.directory.path().join("acl/child"))
                .unwrap()
                .mode()
                & 0o7777,
            0o2750
        );
        share.release(acl_file, acl_handle);
        share.release(node, handle);
        drop(volume);
        share.close();
    }

    #[test]
    #[ignore = "requires root and a private ext4/XFS/tmpfs/overlayfs fixture"]
    fn passthrough_privileged_killpriv_including_uid0_truncate() {
        let mut share = Share::privileged();
        let (node, handle, _) = share
            .create("file", (4242, 4343), lx::O_RDWR, 0o666)
            .unwrap();
        let path = share.directory.path().join("file");
        let set_bits = || {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o6755)).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o6755);
        };
        for kill in [false, true] {
            set_bits();
            share.write_bytes(node, handle, kill, b"data");
            assert_eq!(
                std::fs::metadata(&path).unwrap().mode() & 0o7777,
                if kill { 0o755 } else { 0o6755 }
            );
            set_bits();
            let (error, opened) = share.open_file(node, lx::O_RDWR | lx::O_TRUNC, kill);
            assert_eq!(error, 0);
            assert_eq!(
                std::fs::metadata(&path).unwrap().mode() & 0o7777,
                if kill { 0o755 } else { 0o6755 }
            );
            share.release(node, opened);
            for by_handle in [false, true] {
                set_bits();
                let arg = wire::fuse_setattr_in {
                    valid: wire::FATTR_SIZE
                        | if kill { wire::FATTR_KILL_SUIDGID } else { 0 }
                        | if by_handle { wire::FATTR_FH } else { 0 },
                    fh: handle,
                    size: 0,
                    ..FromZeros::new_zeroed()
                };
                assert_eq!(
                    share
                        .send(wire::FUSE_SETATTR, node, (0, 0), arg.as_bytes())
                        .0,
                    0
                );
                assert_eq!(
                    std::fs::metadata(&path).unwrap().mode() & 0o7777,
                    if kill { 0o755 } else { 0o6755 }
                );
            }
        }
        for kill in [false, true] {
            set_bits();
            let (error, opened) = lxutil::with_dropped_fsetid(|| {
                let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
                let effective = u64::from_str_radix(
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix("CapEff:\t"))
                        .unwrap(),
                    16,
                )
                .unwrap();
                assert_eq!(effective & (1 << 4), 0);
                assert_eq!(FsIdentity::current().uid, 0);
                share.open_file(node, lx::O_RDWR | lx::O_TRUNC, kill)
            })
            .unwrap();
            assert_eq!(error, 0);
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o755);
            share.release(node, opened);
        }
        let volume = lxutil::LxVolume::new(share.directory.path()).unwrap();
        let mut capability = 0x0200_0001u32.to_le_bytes().to_vec();
        for word in [1u32 << 10, 0, 0, 0] {
            capability.extend_from_slice(&word.to_le_bytes());
        }
        volume
            .set_xattr("file", "security.capability", &capability, 0)
            .unwrap();
        assert!(
            volume
                .get_xattr("file", "security.capability", None)
                .unwrap()
                > 0
        );
        share.write_bytes(node, handle, true, b"clear capabilities");
        assert_eq!(
            volume
                .get_xattr("file", "security.capability", None)
                .unwrap_err(),
            lx::Error::ENODATA
        );
        share.release(node, handle);
        drop(volume);
        share.close();
    }
}
