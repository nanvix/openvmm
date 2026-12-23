// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The instruction emulator, for the exits whose message doesn't describe the access in full:
//! string and REP port I/O, and memory intercepts such as MMIO (hv's
//! `docs/openvmm-integration.md`, §8 and §10). It runs on the run page's registers, walks the
//! guest's page tables in its memory, and raises its faults through hv's `PENDING_EVENT0` register.
//!
//! The emulator checks whether the partition maps an address before it accesses guest memory
//! there. It holds the partition's mappings from that check until it calls the devices, finds an
//! address unmapped, or ends, so that a concurrent map or unmap call comes before both the check
//! and the access, or after both. Every call that reaches a device first drops the emulator's
//! view of the mappings, since a device may map or unmap memory, which waits for the view.
//!
//! In stage B, hv's APIC is the VP's, and OpenVMM's own stays idle, so the emulator sends it no
//! access. hv completes a VP's 4-byte MOVs at its xAPIC page's registers, and leaves every other
//! access to the page to the VMM (hv's `docs/abi.md`, "The xAPIC page"). The emulator answers a
//! read within a register's 4 bytes, such as an `AND` whose source is one, from hv's APIC state,
//! which it reads while the VP doesn't run, as a save does: the VP gets what hv's MOV would give
//! it, but for the TPR's sub-class, which CR8 doesn't keep. It drops every other access, where no
//! APIC and no device sees it: a write, which can have effects that only hv's APIC could apply,
//! and a read that goes past a register's 4 bytes, which gives zeros. It warns of each, since a
//! guest whose access is lost misbehaves later.

use crate::memory::MappingsView;
use crate::vp::VpAccess;
use guestmem::GuestMemory;
use hvdef::HV_PAGE_SIZE;
use libhv::hv_abi::message::AccessType;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::IoPortIntercept;
use libhv::hv_abi::message::MemoryIntercept;
use libhv::hv_abi::message::MessageType;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::run_page::RegisterPage;
use std::cell::OnceCell;
use std::cell::RefCell;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt_support_x86emu::emulate::EmuCheckVtlAccessError;
use virt_support_x86emu::emulate::EmuTranslateError;
use virt_support_x86emu::emulate::EmuTranslateResult;
use virt_support_x86emu::emulate::EmulatorMemoryAccess;
use virt_support_x86emu::emulate::EmulatorSupport;
use virt_support_x86emu::emulate::InitialTranslation;
use virt_support_x86emu::emulate::TranslateGvaSupport;
use virt_support_x86emu::emulate::TranslateMode;
use virt_support_x86emu::emulate::emulate_translate_gva;
use virt_support_x86emu::translate::EncryptionMode;
use virt_support_x86emu::translate::TranslationRegisters;
use x86defs::RFlags;
use x86defs::SegmentRegister;
use x86defs::cpuid::Vendor;
use x86emu::Gp;
use x86emu::Segment;

/// In `MemoryIntercept::access_info`: the GVA translates to the GPA, so the emulator needn't walk.
const GVA_TRANSLATES: u8 = 1 << 1;

/// An exit that the emulator runs.
#[derive(Clone, Copy)]
pub(crate) enum Intercept<'a> {
    /// String or REP port I/O.
    Io(&'a IoPortIntercept),
    /// An access to an unmapped guest page, such as MMIO, or one that the page's rights deny, as
    /// the message's type says.
    Memory(MessageType, &'a MemoryIntercept),
}

impl Intercept<'_> {
    fn header(&self) -> &InterceptHeader {
        match self {
            Self::Io(io) => &io.header,
            Self::Memory(_, memory) => &memory.header,
        }
    }
}

impl VpAccess<'_> {
    /// Runs the instruction that `intercept` exited at in the emulator, which completes it in the
    /// run page, or makes hv inject the fault that it raises.
    pub(crate) async fn emulate(
        &mut self,
        dev: &impl CpuIo,
        intercept: Intercept<'_>,
    ) -> Result<(), VpHaltReason> {
        let partition = self.partition;
        let memory = EmulatorMemoryAccess {
            gm: &partition.gm,
            kx_gm: &partition.gm,
            ux_gm: &partition.gm,
        };
        let held = RefCell::new(None);
        let xapic_page = OnceCell::new();
        let dev = Devices {
            dev,
            held: &held,
            xapic_page: &xapic_page,
        };
        let mut emulation = Emulation {
            vp_index: self.vp_index(),
            processor: self,
            dev: &dev,
            intercept,
            held: &held,
            xapic_page: &xapic_page,
        };
        virt_support_x86emu::emulate::emulate(&mut emulation, &memory, &dev).await
    }
}

/// The emulator's view of a VP, over its run page.
struct Emulation<'a, 'b, D> {
    vp_index: VpIndex,
    processor: &'a mut VpAccess<'b>,
    dev: &'a D,
    intercept: Intercept<'a>,
    /// The mappings that the emulator's checks of addresses saw, held from the first check until
    /// a call to the devices, a check that finds its address unmapped, or the emulation's end: the
    /// guest-memory accesses that follow the checks come before any change of them.
    held: &'a RefCell<Option<MappingsView<'b>>>,
    /// Stage B: the page of hv's APIC, if it's in xAPIC mode, which hv reads once the emulator
    /// first asks for it.
    xapic_page: &'a OnceCell<Option<u64>>,
}

/// The devices, for the emulator: each call that reaches a device first drops the emulator's view
/// of the mappings, since a device may map or unmap memory, which waits for the view.
struct Devices<'a, 'b, D> {
    dev: &'a D,
    held: &'a RefCell<Option<MappingsView<'b>>>,
    /// [`Emulation::xapic_page`].
    xapic_page: &'a OnceCell<Option<u64>>,
}

impl<D> Devices<'_, '_, D> {
    fn release(&self) {
        self.held.borrow_mut().take();
    }
}

/// Stage B: warns that the VMM drops VP `vp`'s access of `len` bytes at `address`, in hv's xAPIC
/// page, in `direction`.
fn drop_xapic_access(vp: VpIndex, address: u64, len: usize, direction: &str) {
    tracelimit::warn_ratelimited!(
        vp = vp.index(),
        address,
        len,
        direction,
        "dropped an access to hv's xAPIC page that hv left to the VMM"
    );
}

impl<D: CpuIo> CpuIo for Devices<'_, '_, D> {
    // A lookup in the chipset's MMIO ranges, which reaches no device, so the mappings stay held.
    fn is_mmio(&self, address: u64) -> bool {
        self.dev.is_mmio(address)
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        self.release();
        self.dev.acknowledge_pic_interrupt()
    }

    fn handle_eoi(&self, irq: u32) {
        self.release();
        self.dev.handle_eoi(irq);
    }

    async fn read_mmio(&self, vp: VpIndex, address: u64, data: &mut [u8]) {
        self.release();
        self.dev.read_mmio(vp, address, data).await;
    }

    // A compare-exchange writes here without the emulator's check for the APIC's page, after its
    // read found the page.
    async fn write_mmio(&self, vp: VpIndex, address: u64, data: &[u8]) {
        if self.xapic_page.get().copied().flatten() == Some(address & !(HV_PAGE_SIZE - 1)) {
            drop_xapic_access(vp, address, data.len(), "write");
            return;
        }
        self.release();
        self.dev.write_mmio(vp, address, data).await;
    }

    async fn read_io(&self, vp: VpIndex, port: u16, data: &mut [u8]) {
        self.release();
        self.dev.read_io(vp, port, data).await;
    }

    async fn write_io(&self, vp: VpIndex, port: u16, data: &[u8]) {
        self.release();
        self.dev.write_io(vp, port, data).await;
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        self.release();
        self.dev.fatal_error(error)
    }
}

impl<D> Emulation<'_, '_, D> {
    fn page(&mut self) -> &mut RegisterPage {
        &mut self.processor.vp.run_page().registers
    }
}

/// A segment register of the register page, as the emulator takes it.
fn segment(segment: libhv::hv_abi::register::SegmentRegister) -> SegmentRegister {
    SegmentRegister {
        base: segment.base,
        limit: segment.limit,
        selector: segment.selector,
        attributes: segment.attributes.into(),
    }
}

/// The name of XMM register `index`, which hv holds as a register, as it does XMM6 to XMM15, which
/// the register page doesn't.
fn xmm(index: usize) -> RegisterName {
    RegisterName(RegisterName::XMM0.0 + index as u32)
}

impl<D: CpuIo> EmulatorSupport for Emulation<'_, '_, D> {
    fn vp_index(&self) -> VpIndex {
        self.vp_index
    }

    fn vendor(&self) -> Vendor {
        self.processor.partition.caps.vendor
    }

    fn gp(&mut self, index: Gp) -> u64 {
        self.page().gp[index as usize]
    }

    fn set_gp(&mut self, index: Gp, value: u64) {
        self.processor.set_gp(index as usize, value);
    }

    fn rip(&mut self) -> u64 {
        self.page().rip
    }

    fn set_rip(&mut self, value: u64) {
        let page = self.page();
        page.rip = value;
        page.dirty |= RegisterPage::DIRTY_INSTRUCTION_POINTER;
    }

    fn segment(&mut self, index: Segment) -> SegmentRegister {
        segment(self.page().segments[index as usize])
    }

    fn efer(&mut self) -> u64 {
        self.page().efer
    }

    fn cr0(&mut self) -> u64 {
        self.page().cr0
    }

    fn cr4(&mut self) -> u64 {
        self.page().cr4
    }

    fn rflags(&mut self) -> RFlags {
        self.page().rflags.into()
    }

    fn set_rflags(&mut self, value: RFlags) {
        let page = self.page();
        page.rflags = value.into();
        page.dirty |= RegisterPage::DIRTY_FLAGS;
    }

    fn xmm(&mut self, index: usize) -> u128 {
        if let Some(&value) = self.page().xmm.get(index) {
            return value;
        }
        let mut value = [0];
        self.processor
            .vp
            .get_registers(&[xmm(index)], &mut value)
            .expect("hv reads XMM6 to XMM15");
        value[0]
    }

    fn set_xmm(&mut self, index: usize, value: u128) {
        let page = self.page();
        if let Some(xmm) = page.xmm.get_mut(index) {
            *xmm = value;
            page.dirty |= RegisterPage::DIRTY_XMM;
        } else {
            self.processor
                .vp
                .set_registers(&[xmm(index)], &[value])
                .expect("hv writes XMM6 to XMM15");
        }
    }

    fn flush(&mut self) {}

    fn instruction_bytes(&self) -> &[u8] {
        let (bytes, count) = match self.intercept {
            Intercept::Io(io) => (&io.instruction_bytes, io.instruction_byte_count),
            Intercept::Memory(_, memory) => {
                (&memory.instruction_bytes, memory.instruction_byte_count)
            }
        };
        &bytes[..usize::from(count).min(bytes.len())]
    }

    fn physical_address(&self) -> Option<u64> {
        match self.intercept {
            Intercept::Io(_) => None,
            Intercept::Memory(_, memory) => Some(memory.gpa),
        }
    }

    fn initial_gva_translation(&mut self) -> Option<InitialTranslation> {
        let Intercept::Memory(_, memory) = self.intercept else {
            return None;
        };
        if memory.access_info & GVA_TRANSLATES == 0 {
            return None;
        }
        let translate_mode = match memory.header.access_type {
            AccessType::READ => TranslateMode::Read,
            AccessType::WRITE => TranslateMode::Write,
            AccessType::EXECUTE => TranslateMode::Execute,
            _ => return None,
        };
        Some(InitialTranslation {
            gva: memory.gva,
            gpa: memory.gpa,
            translate_mode,
        })
    }

    fn interruption_pending(&self) -> bool {
        self.intercept.header().execution_state.0 & ExecutionState::INTERRUPTION_PENDING != 0
    }

    fn check_vtl_access(
        &mut self,
        _gpa: u64,
        _mode: TranslateMode,
    ) -> Result<(), EmuCheckVtlAccessError> {
        Ok(())
    }

    fn translate_gva(
        &mut self,
        gva: u64,
        mode: TranslateMode,
    ) -> Result<EmuTranslateResult, EmuTranslateError> {
        emulate_translate_gva(self, gva, mode)
    }

    fn inject_pending_event(&mut self, event: hvdef::HvX64PendingEvent) {
        // The emulator raises only exceptions, whose event fits in pending event 0, as hv requires:
        // its pending event 1 takes only zero.
        debug_assert_eq!(u128::from(event.reg_1), 0, "not an exception");
        let exception = hvdef::HvX64PendingExceptionEvent::from(u128::from(event.reg_0));
        tracing::debug!(
            vector = exception.vector(),
            error_code = exception.error_code(),
            parameter = exception.exception_parameter(),
            rip = self.page().rip,
            "the emulator raises an exception"
        );
        self.processor
            .vp
            .set_registers(&[RegisterName::PENDING_EVENT0], &[u128::from(event.reg_0)])
            .expect("hv takes the emulator's exceptions");
    }

    fn is_gpa_mapped(&self, gpa: u64, write: bool) -> bool {
        let mut held = self.held.borrow_mut();
        // hv's exit is authoritative for the page that it found unmapped, whatever the mappings
        // say now.
        if let Intercept::Memory(kind, memory) = self.intercept
            && kind == MessageType::UNMAPPED_GPA
            && gpa / HV_PAGE_SIZE == memory.gpa / HV_PAGE_SIZE
        {
            *held = None;
            return false;
        }
        // An unmapped range is MMIO, even where the memory layout has RAM, as when OpenVMM hides a
        // range from the guest. The guest only reads a read-only range, such as RAM that the legacy
        // chipset's PAM registers write-protect, which hv maps in place or from a copy
        // (`memory.rs`): its writes go to the devices, as `virt_whp` sends them. The mappings stay
        // held for a guest-memory access, and the devices drop them for theirs.
        let partition = self.processor.partition;
        let mappings = held.get_or_insert_with(|| partition.mappings.view());
        let mapped = mappings
            .writable(gpa)
            .is_some_and(|writable| writable || !write);
        if !mapped {
            *held = None;
        }
        mapped
    }

    fn lapic_base_address(&self) -> Option<u64> {
        if self.processor.partition.stage_b {
            return *self
                .xapic_page
                .get_or_init(|| self.processor.hv_xapic_page());
        }
        self.processor.apic_base()
    }

    fn lapic_read(&mut self, address: u64, data: &mut [u8]) {
        if self.processor.partition.stage_b {
            // hv's registers are 4 bytes at the start of 16: a read within them, such as an `AND`
            // or a `TEST` whose source is a register, gets hv's value, but a read that goes past
            // them has no value to get, as on a processor, where it's undefined.
            let byte = (address & 0xf) as usize;
            if byte + data.len() <= 4 {
                let value = self.processor.hv_xapic_register(address);
                data.copy_from_slice(&value.to_le_bytes()[byte..byte + data.len()]);
                return;
            }
            drop_xapic_access(self.vp_index, address, data.len(), "read");
            data.fill(0);
            return;
        }
        self.processor.apic_read(self.dev, address, data);
    }

    fn lapic_write(&mut self, address: u64, data: &[u8]) {
        if self.processor.partition.stage_b {
            drop_xapic_access(self.vp_index, address, data.len(), "write");
            return;
        }
        self.processor.apic_write(self.dev, address, data);
    }
}

impl<D> TranslateGvaSupport for Emulation<'_, '_, D> {
    fn guest_memory(&self) -> &GuestMemory {
        &self.processor.partition.gm
    }

    fn acquire_tlb_lock(&mut self) {}

    fn registers(&mut self) -> TranslationRegisters {
        let page = self.page();
        TranslationRegisters {
            cr0: page.cr0,
            cr4: page.cr4,
            efer: page.efer,
            cr3: page.cr3,
            rflags: page.rflags,
            ss: segment(page.segments[Segment::SS as usize]),
            encryption_mode: EncryptionMode::None,
        }
    }
}
