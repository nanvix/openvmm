// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::tests::build;
use crate::tests::fake_hv;
use hvdef::Vtl;
use libhv::hv_abi::register::RegisterName;
use pal_async::DefaultDriver;
use pal_async::async_test;
use virt::BindProcessor;
use virt::Processor;
use virt::VpIndex;
use virt::state::StateElement;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use vm_topology::processor::TopologyBuilder;

// Test: Set a VP's registers, MTRRs, and PAT, as the VMM does at boot, then read them back.
// Expected: hv holds each value under its TLFS register name, and the reads return what the
//       writes set.
#[async_test]
async fn sets_and_gets_register_state(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, mut vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mut processor = vps[0].bind().unwrap();
    let mut access = processor.access_state(Vtl::Vtl0);
    let vp_info = topology.vp_arch(VpIndex::BSP);
    let mut registers = vp::Registers::at_reset(access.caps(), &vp_info);
    registers.rax = 0x1234;
    registers.rip = 0x10_0000;
    let mtrrs = vp::Mtrrs::at_reset(access.caps(), &vp_info);
    let pat = vp::Pat::at_reset(access.caps(), &vp_info);

    access.set_registers(&registers).unwrap();
    access.set_mtrrs(&mtrrs).unwrap();
    access.set_pat(&pat).unwrap();
    assert_eq!(access.registers().unwrap(), registers);
    assert_eq!(access.mtrrs().unwrap(), mtrrs);
    assert_eq!(access.pat().unwrap(), pat);
    let id = fake.partitions()[0];
    assert_eq!(fake.register(id, 0, RegisterName::RIP.0), 0x10_0000);
    assert_eq!(fake.register(id, 0, RegisterName::PAT.0), pat.value.into());
}

// Test: Write a VP's XSAVE state with a value in XMM0, then read it back.
// Expected: hv takes the state in the compacted format, its XMM0 holds the value, and the read
//       returns the state that the write set.
#[async_test]
async fn sets_and_gets_xsave_state(driver: DefaultDriver) {
    /// Where the compacted format holds XMM0, and the byte of `XSTATE_BV` with the SSE bit.
    const XMM0: usize = 160;
    const XSTATE_BV: usize = 512;
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, mut vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mut processor = vps[0].bind().unwrap();
    let mut access = processor.access_state(Vtl::Vtl0);
    let mut data = access.xsave().unwrap().compact().to_vec();
    data[XMM0..][..16].copy_from_slice(&0x1234_u128.to_le_bytes());
    data[XSTATE_BV] |= 1 << 1;
    let xsave = vp::Xsave::from_compact(&data, access.caps());

    access.set_xsave(&xsave).unwrap();
    let id = fake.partitions()[0];
    assert_eq!(fake.register(id, 0, RegisterName::XMM0.0), 0x1234);
    assert_eq!(access.xsave().unwrap().compact(), xsave.compact());
}
