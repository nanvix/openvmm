// Copyright (c) 2026 Pedro Henrique Penna.
// Licensed under the MIT License.

//! Stub of hv's `libhv`, the safe API over hvdrv's `/dev/hv`.
//!
//! This crate stands in for hv's `root/libhv` until hv's hypercall ABI v0
//! exists, so that `virt_hv` builds. Its types follow the contracts in hv's
//! `docs/openvmm-integration.md`: child partitions, guest memory mappings, and
//! VPs with a run page shared by the VMM, hvdrv, and hv. Every operation that
//! would reach the driver fails with [`Error::Unsupported`].

#![cfg(target_os = "linux")]
// UNSAFETY: Declaring a mapping function whose caller guarantees that the
// mapped memory outlives the mapping.
#![expect(unsafe_code)]

use std::fs::File;
use std::io;
use std::sync::atomic::AtomicU8;

/// The device node that hvdrv creates.
pub const DEVICE_PATH: &str = "/dev/hv";

/// The size of an exit message (the TLFS `HV_MESSAGE` layout).
pub const MESSAGE_SIZE: usize = 256;

/// The size of the register page (the TLFS `HV_X64_REGISTER_PAGE` layout).
pub const REGISTER_PAGE_SIZE: usize = 4096;

/// A libhv error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `/dev/hv` could not be opened.
    #[error("failed to open {DEVICE_PATH}")]
    Open(#[source] io::Error),
    /// The stub does not implement hv's ABI.
    #[error("hv ABI v0 is not implemented by the libhv stub")]
    Unsupported,
}

/// A libhv result.
pub type Result<T> = std::result::Result<T, Error>;

/// Child partition creation parameters.
#[derive(Debug, Clone)]
pub struct PartitionConfig {
    /// The number of VPs.
    pub vp_count: u32,
}

/// A CPUID result for one leaf and, if `index` is set, one subleaf.
#[derive(Debug, Copy, Clone)]
pub struct CpuidEntry {
    /// The leaf (EAX input).
    pub function: u32,
    /// The subleaf (ECX input), or `None` if the leaf ignores ECX.
    pub index: Option<u32>,
    /// EAX, EBX, ECX, and EDX.
    pub result: [u32; 4],
}

/// Second-level access rights of a guest physical mapping.
#[derive(Debug, Copy, Clone)]
pub struct MapFlags {
    /// The guest may write the pages.
    pub writable: bool,
    /// The guest may execute from the pages.
    pub executable: bool,
}

/// VP state that is transferred as a blob rather than as registers.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum VpStateKind {
    /// XSAVE state in the compacted format.
    Xsave,
}

/// How a dispatch ended.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// The VP exited to the VMM; the run page holds the exit message.
    Exit,
    /// The dispatch was cancelled by `immediate_exit` or a pending signal.
    Cancelled,
}

/// An event for hv to inject at the next dispatch, encoded as the VMX
/// VM-entry interruption-information field.
///
/// hv clears the valid bit once it has injected the event. If the VP cannot
/// take the event when it is dispatched, hv keeps it pending and injects it as
/// soon as the VP can take it.
#[repr(C)]
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct InjectEvent {
    /// Vector, type, error-code-valid, and valid bits.
    pub info: u32,
    /// The error code, if the event delivers one.
    pub error_code: u32,
}

impl InjectEvent {
    const VALID: u32 = 1 << 31;
    const TYPE_NMI: u32 = 2 << 8;

    /// An external interrupt with `vector`.
    pub fn interrupt(vector: u8) -> Self {
        Self {
            info: Self::VALID | u32::from(vector),
            error_code: 0,
        }
    }

    /// A non-maskable interrupt.
    pub fn nmi() -> Self {
        Self {
            info: Self::VALID | Self::TYPE_NMI | 2,
            error_code: 0,
        }
    }

    /// Returns whether the event still waits for injection.
    pub fn is_pending(&self) -> bool {
        self.info & Self::VALID != 0
    }
}

/// The register page of a VP.
#[repr(C, align(4096))]
pub struct RegisterPage(pub [u8; REGISTER_PAGE_SIZE]);

/// The control part of a VP's run page.
///
/// The VMM writes the inputs between dispatches. hv consumes them when the VP
/// is dispatched, and writes the exit message before the dispatch returns
/// [`DispatchOutcome::Exit`].
#[repr(C, align(4096))]
pub struct RunControl {
    /// The exit message.
    pub message: [u8; MESSAGE_SIZE],
    /// The event to inject at the next dispatch.
    pub inject: InjectEvent,
    /// When nonzero, hvdrv returns [`DispatchOutcome::Cancelled`] without
    /// dispatching the VP. See [`Vp::immediate_exit`].
    pub immediate_exit: AtomicU8,
    /// Requests an exit as soon as the VP can take an external interrupt.
    pub request_interrupt_window: u8,
    /// Requests an exit as soon as the VP can take an NMI.
    pub request_nmi_window: u8,
}

/// An open handle to hvdrv.
pub struct Hv {
    _device: File,
}

impl Hv {
    /// Opens [`DEVICE_PATH`].
    pub fn open() -> Result<Self> {
        let device = File::options()
            .read(true)
            .write(true)
            .open(DEVICE_PATH)
            .map_err(Error::Open)?;
        Ok(Self::from_file(device))
    }

    /// Wraps an open [`DEVICE_PATH`].
    pub fn from_file(device: File) -> Self {
        Self { _device: device }
    }

    /// Returns the CPUID results that hv can virtualize for a child.
    pub fn supported_cpuid(&self) -> Result<Vec<CpuidEntry>> {
        Err(Error::Unsupported)
    }

    /// Creates a child partition.
    pub fn create_partition(&self, _config: &PartitionConfig) -> Result<Partition> {
        Err(Error::Unsupported)
    }
}

/// A child partition. Dropping it deletes the partition.
pub struct Partition {
    _private: (),
}

impl Partition {
    /// Sets the CPUID results that VP `vp` observes.
    pub fn set_vp_cpuid(&self, _vp: u32, _entries: &[CpuidEntry]) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Maps `size` bytes of this process's memory at `user_va` to the guest
    /// physical range starting at `gpa`. hvdrv pins the pages.
    ///
    /// # Safety
    ///
    /// The caller must keep the virtual range mapped, and must not reuse it,
    /// until it unmaps the guest physical range.
    pub unsafe fn map_gpa_range(
        &self,
        _user_va: *mut u8,
        _size: usize,
        _gpa: u64,
        _flags: MapFlags,
    ) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Unmaps a guest physical range. Returns once no CPU can still access
    /// the range, after which hvdrv unpins its pages.
    pub fn unmap_gpa_range(&self, _gpa: u64, _size: u64) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Creates VP `vp` and maps its run page.
    pub fn create_vp(&self, _vp: u32) -> Result<Vp> {
        Err(Error::Unsupported)
    }

    /// Finalizes the partition. VPs can be dispatched afterwards.
    pub fn finalize(&self) -> Result<()> {
        Err(Error::Unsupported)
    }
}

/// A child VP and its run page. Dropping it deletes the VP.
pub struct Vp {
    control: Box<RunControl>,
    registers: Box<RegisterPage>,
}

impl Vp {
    /// Returns the immediate-exit flag of the run page.
    ///
    /// Unlike the rest of the run page, the flag may be written at any time,
    /// including by a signal handler on the VP's thread while it dispatches.
    pub fn immediate_exit(&self) -> &AtomicU8 {
        &self.control.immediate_exit
    }

    /// Returns the run page's control part. The VP is not running while the
    /// caller holds it.
    pub fn control(&mut self) -> &mut RunControl {
        &mut self.control
    }

    /// Returns the register page, which hv fills on every exit and reloads
    /// (for fields marked dirty) on the next dispatch.
    pub fn register_page(&mut self) -> &mut RegisterPage {
        &mut self.registers
    }

    /// Runs the VP on the calling thread until it exits to the VMM or the
    /// dispatch is cancelled.
    pub fn dispatch(&self) -> Result<DispatchOutcome> {
        Err(Error::Unsupported)
    }

    /// Reads registers by TLFS register name.
    pub fn get_registers(&self, _names: &[u32], _values: &mut [u128]) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Writes registers by TLFS register name.
    pub fn set_registers(&self, _names: &[u32], _values: &[u128]) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Reads a state blob into `data`.
    pub fn get_state(&self, _kind: VpStateKind, _data: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
    }

    /// Writes a state blob.
    pub fn set_state(&self, _kind: VpStateKind, _data: &[u8]) -> Result<()> {
        Err(Error::Unsupported)
    }
}
