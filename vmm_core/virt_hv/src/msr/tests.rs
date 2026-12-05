// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::MsrFault;
use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::tests::Pic;
use crate::tests::build;
use crate::tests::build_on_amd;
use crate::tests::fake_hv;
use libhv::hv_abi::hypercall::Status;
use libhv::hv_abi::register::RegisterName;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::io;
use virt::BindProcessor;
use virt::x86::MsrError;
use vm_topology::processor::TopologyBuilder;

/// A one-VP partition, with its fake hv and its ID there.
async fn one_vp(driver: &DefaultDriver) -> (FakeHv, u64, HvPartition, HvProcessorBinder) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, mut binders) = build(driver, &fake, &topology, &[]).await.unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (fake, id, partition, binders.remove(0))
}

// Test: Write the default memory type, variable range 1's mask, and the last fixed range through
//       their MSRs, read each back, and read and write IA32_MTRRCAP.
// Expected: hv's registers for the MTRRs hold the values, which the reads return. IA32_MTRRCAP
//       names 8 variable ranges, the fixed ranges, and write combining, and its write raises #GP.
#[async_test]
async fn keeps_the_mtrrs_in_hvs_registers(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let dev = Pic::default();

    let mtrrs = [
        (0x2ff, RegisterName::MTRR_DEF_TYPE.0, 0xc06),
        (0x203, RegisterName::MTRR_PHYS_MASK0.0 + 1, 0xf_c000_0800),
        (
            0x26f,
            RegisterName::MTRR_FIX64K_00000.0 + 10,
            0x0505_0505_0606_0606,
        ),
    ];
    for (msr, register, value) in mtrrs {
        processor.write_msr(&dev, msr, value).unwrap();
        assert_eq!(fake.register(id, 0, register), value.into());
        assert!(matches!(processor.read_msr(&dev, msr), Ok(v) if v == value));
    }
    assert!(matches!(processor.read_msr(&dev, 0xfe), Ok(0x508)));
    assert!(matches!(
        processor.write_msr(&dev, 0xfe, 0),
        Err(MsrFault::Gp(_))
    ));
}

// Test: Write an MTRR while hv refuses the value, then while hv fails for another reason.
// Expected: The first write raises #GP, as the CPU does for a reserved bit or an invalid memory
//       type; the second fails with hv's error, which halts the VP.
#[async_test]
async fn fails_mtrr_writes_that_hv_refuses(driver: DefaultDriver) {
    let (fake, _id, _partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let dev = Pic::default();

    let invalid = Status::INVALID_REGISTER_VALUE;
    fake.fail_next(io::ErrorKind::InvalidInput, invalid);
    assert!(matches!(
        processor.write_msr(&dev, 0x2ff, 0x2),
        Err(MsrFault::Gp(MsrError::InvalidAccess))
    ));
    fake.fail_next(io::ErrorKind::ResourceBusy, Status::INVALID_VP_STATE);
    assert!(matches!(
        processor.write_msr(&dev, 0x2ff, 0x6),
        Err(MsrFault::Hv(_))
    ));
}

// Test: Read the MSRs that the VMM answers for the CPUID policy and for Linux, write the values
//       that the CPU takes, and write values that it refuses.
// Expected: IA32_MISC_ENABLE has fast strings and no BTS or PEBS, IA32_FEATURE_CONTROL is locked,
//       and the others read as zero. The CPU's writes succeed. Writes to read-only or locked
//       MSRs, of a reserved bit, or of a microcode revision, raise #GP, as does a read of an
//       unknown MSR.
#[async_test]
async fn answers_the_msrs_that_linux_reads(driver: DefaultDriver) {
    let (_fake, _id, _partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let dev = Pic::default();

    let reads = [
        (0x1a0, 0x1801),
        (0x3a, 1),
        (0x17, 0),
        (0x179, 0),
        (0x17a, 0),
        (0x8b, 0),
        (0xce, 0),
    ];
    for (msr, value) in reads {
        assert!(matches!(processor.read_msr(&dev, msr), Ok(v) if v == value));
    }
    for (msr, value) in [(0x8b, 0), (0x17a, 0), (0x1a0, 1), (0x79, 1), (0xce, 0)] {
        assert!(processor.write_msr(&dev, msr, value).is_ok());
    }
    for (msr, value) in [(0x3a, 5), (0x17, 0), (0x179, 0), (0x17a, 1 << 3), (0x8b, 1)] {
        assert!(matches!(
            processor.write_msr(&dev, msr, value),
            Err(MsrFault::Gp(MsrError::InvalidAccess))
        ));
    }
    assert!(matches!(
        processor.read_msr(&dev, 0x79),
        Err(MsrFault::Gp(MsrError::Unknown))
    ));
}

// Test: On an AMD root, read the AMD MSRs that guests read on AMD's processors (the legacy
//       performance counters, SYSCFG, HWCR, IGNNE, NB_CFG, the OS-visible workarounds, and LS_CFG,
//       DE_CFG, and EX_CFG), write them, and read them again; then read HWCR on an Intel root.
// Expected: On AMD, HWCR reads its TscFreqSel and the others zero, before and after the writes,
//       which go nowhere; but SYSCFG's and the workarounds' writes raise #GP. On Intel, HWCR is
//       unknown, and its read raises #GP.
#[async_test]
async fn answers_amds_msrs_on_amd(driver: DefaultDriver) {
    let fake = fake_hv();
    let (_partition, mut binders) = build_on_amd(&driver, &fake).await.unwrap();
    let mut processor = binders[0].bind().unwrap();
    let dev = Pic::default();

    let hwcr = 0xc001_0015;
    let reads = [
        (0xc001_0000, 0),
        (0xc001_0007, 0),
        (0xc001_0010, 0),
        (hwcr, 1 << 24),
        (0xc001_0115, 0),
        (0xc001_001f, 0),
        (0xc001_0140, 0),
        (0xc001_0141, 0),
        (0xc001_1020, 0),
        (0xc001_1029, 0),
        (0xc001_102c, 0),
    ];
    for (msr, value) in reads {
        assert!(matches!(processor.read_msr(&dev, msr), Ok(v) if v == value));
    }
    let writable = [
        0xc001_0000,
        0xc001_0007,
        hwcr,
        0xc001_0115,
        0xc001_001f,
        0xc001_1029,
    ];
    for msr in writable {
        assert!(processor.write_msr(&dev, msr, !0).is_ok());
    }
    for (msr, value) in reads {
        assert!(matches!(processor.read_msr(&dev, msr), Ok(v) if v == value));
    }
    for msr in [0xc001_0010, 0xc001_0140] {
        assert!(matches!(
            processor.write_msr(&dev, msr, 0),
            Err(MsrFault::Gp(MsrError::Unknown))
        ));
    }

    let (_fake, _id, _partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    assert!(matches!(
        processor.read_msr(&dev, hwcr),
        Err(MsrFault::Gp(MsrError::Unknown))
    ));
}
