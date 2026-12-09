// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::harness::dispatch_request;
use super::harness::initialized_session;
use super::harness::make_request;
use super::*;
use test_with_tracing::test;

struct OpenFs(Arc<Mutex<Option<(u32, u32)>>>);

impl Fuse for OpenFs {
    fn open_with_arg(&self, request: &Request, arg: &fuse_open_in) -> lx::Result<fuse_open_out> {
        assert_eq!(request.node_id(), FUSE_ROOT_ID);
        *self.0.lock() = Some((arg.flags, arg.open_flags));
        Ok(fuse_open_out {
            fh: 42,
            ..fuse_open_out::new_zeroed()
        })
    }
}

struct LegacyFs(Arc<Mutex<Option<u32>>>);

impl Fuse for LegacyFs {
    fn open(&self, _request: &Request, flags: u32) -> lx::Result<fuse_open_out> {
        *self.0.lock() = Some(flags);
        Ok(fuse_open_out::new_zeroed())
    }
}

#[test]
fn dispatch_preserves_fuse_open_flags_separately_from_linux_flags() {
    let seen = Arc::default();
    let session = initialized_session(OpenFs(Arc::clone(&seen)));
    let arg = fuse_open_in {
        flags: lx::O_WRONLY as u32 | lx::O_TRUNC as u32,
        open_flags: FUSE_OPEN_KILL_SUIDGID | 0x8000_0000,
    };
    let (header, body) = dispatch_request(&session, &make_request(FUSE_OPEN, 2, &arg, &[]));
    assert_eq!(header.error, 0);
    assert_eq!(fuse_open_out::read_from_bytes(&body).unwrap().fh, 42);
    assert_eq!(*seen.lock(), Some((arg.flags, arg.open_flags)));
}

#[test]
fn default_open_with_arg_preserves_existing_open_implementations() {
    let seen = Arc::default();
    let session = initialized_session(LegacyFs(Arc::clone(&seen)));
    let arg = fuse_open_in {
        flags: lx::O_RDWR as u32,
        open_flags: FUSE_OPEN_KILL_SUIDGID,
    };
    let (header, _) = dispatch_request(&session, &make_request(FUSE_OPEN, 2, &arg, &[]));
    assert_eq!(header.error, 0);
    assert_eq!(*seen.lock(), Some(arg.flags));
}
