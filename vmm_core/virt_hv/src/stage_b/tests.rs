// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::tests::build_two_vps;
use crate::tests::fake_hv_with;
use crate::tests::fake_hv_with_stage_b;
use hvdef::Vtl;
use libhv::hv_abi::discovery::Features;
use libhv::hv_abi::register::RegisterName;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use virt::BindProcessor;
use virt::Processor;
use virt::VpIndex;
use virt::state::StateElement;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use virt::x86::vp::VpSavedState;
use vm_topology::processor::TopologyBuilder;
use vmcore::save_restore::SavedStateBlob;
use x86defs::apic::ApicRegister;

// Test: Build a two-VP stage B partition.
// Expected: hv gets each VP's APIC ID from the topology, in setup.
#[async_test]
async fn sets_the_apic_ids_in_setup(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, _partition, _vps) = build_two_vps(&driver, &fake, false).await;
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    for (vp, info) in topology.vps_arch().enumerate() {
        let apic_id = fake.register(id, vp as u32, RegisterName::INITIAL_APIC_ID.0);
        assert_eq!(apic_id, info.apic_id.into());
    }
}

// Test: Build a two-VP partition, in stage B and in stage A, and save each VP's activity.
// Expected: In both, it's the one that a VP has at reset: the BSP runs, and the AP waits for a SIPI.
//       In stage B, hv holds the AP: its internal activity state has startup suspend, bit 0, set. In
//       stage A, the VMM does, and hv's stays 0.
#[async_test]
async fn holds_the_ap_until_its_sipi(driver: DefaultDriver) {
    for (keep_stage_a, hv_activities) in [(false, [0, 1]), (true, [0, 0])] {
        let fake = fake_hv_with_stage_b();
        let (id, _partition, mut vps) = build_two_vps(&driver, &fake, keep_stage_a).await;
        let topology = TopologyBuilder::new_x86().build(2).unwrap();
        for ((info, vp), hv_activity) in topology.vps_arch().zip(&mut vps).zip(hv_activities) {
            let index = info.base.vp_index.index();
            assert_eq!(
                fake.register(id, index, RegisterName::INTERNAL_ACTIVITY_STATE.0),
                hv_activity,
                "keep_stage_a {keep_stage_a}, VP {index}"
            );
            let mut processor = vp.bind().unwrap();
            let mut access = processor.access_state(Vtl::Vtl0);
            let at_reset = vp::Activity::at_reset(access.caps(), &info);
            assert_eq!(
                access.activity().unwrap(),
                at_reset,
                "keep_stage_a {keep_stage_a}, VP {index}"
            );
        }
    }
}

// Test: In a stage B partition, set VP 0's CR8, and its activity as halted with an NMI pending, and
//       an INIT and a SIPI waiting. Then restore its APIC as it is at reset, but with an error that
//       the ESR latched, and with its timer in periodic mode, 40 of 100 counts from its end, and
//       save the APIC and the activity.
// Expected: hv takes `ApicBase`, and an APIC state whose errors since the last ESR write are zero,
//       with IRR bit 2, the pending NMI, kept, and with the timer's counts. CR8 stays, and so do
//       the INIT and the SIPI. The saved APIC is the restored one, without the NMI, which the saved
//       activity holds, as halted.
#[async_test]
async fn saves_and_restores_hvs_apic_and_activity(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, _partition, mut vps) = build_two_vps(&driver, &fake, false).await;
    let mut processor = vps[0].bind().unwrap();
    let mut access = processor.access_state(Vtl::Vtl0);
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let vp_info = topology.vp_arch(VpIndex::BSP);
    let mut registers = vp::Registers::at_reset(access.caps(), &vp_info);
    registers.cr8 = 5;
    access.set_registers(&registers).unwrap();
    let mut activity = vp::Activity::at_reset(access.caps(), &vp_info);
    activity.mp_state = vp::MpState::Halted;
    activity.nmi_pending = true;
    activity.latched = vp::LatchedInitSipi {
        init: true,
        sipi: Some(0x9a),
    };
    access.set_activity(&activity).unwrap();
    let mut apic = vp::Apic::at_reset(access.caps(), &vp_info);
    for (register, value) in [
        (ApicRegister::ESR, 0x40),
        (ApicRegister::LVT_TIMER, 0x2_0041),
        (ApicRegister::TIMER_ICR, 100),
        (ApicRegister::TIMER_CCR, 40),
        (ApicRegister::TIMER_DCR, 0xb),
    ] {
        apic.registers[register.0 as usize] = value;
    }

    access.set_apic(&apic).unwrap();
    assert_eq!(
        fake.register(id, 0, RegisterName::APIC_BASE.0),
        apic.apic_base.into()
    );
    assert_eq!(fake.register(id, 0, RegisterName::CR8.0), 5);
    let state = access.vp.apic_state().unwrap();
    assert_eq!((state.apic_esr, state.apic_error_status), (0x40, 0));
    assert_eq!(state.apic_lvt_timer, 0x2_0041);
    assert_eq!(state.apic_initial_count, 100);
    assert_eq!(state.apic_counter_value, 40);
    assert_eq!(state.apic_divide_configuration, 0xb);
    assert_eq!(state.apic_irr[0], 1 << 2);
    assert_eq!(access.apic().unwrap(), apic);
    assert_eq!(access.activity().unwrap(), activity);
    assert_eq!(
        fake.register(id, 0, RegisterName::INTERNAL_ACTIVITY_STATE.0),
        2
    );
    assert_eq!(
        fake.register(id, 0, RegisterName::LATCHED_INIT_SIPI.0),
        0x9a03
    );
}

// Test: Save the state of a stage A VP and of a stage B one, neither with an armed timer, in the
//       encoding that a snapshot has, and restore each in both stages.
// Expected: Only the stage B state has a TSC deadline, which is 0. A state restores in its own
//       stage. In the other one, the restore fails before it sets anything, and the error says which
//       stage saved the state: `rip`, which every state has, stays as it was.
#[async_test]
async fn restores_a_state_only_in_the_stage_that_saved_it(driver: DefaultDriver) {
    const SAVED_RIP: u64 = 0x1234;
    let mut states = Vec::new();
    for keep_stage_a in [true, false] {
        let fake = fake_hv_with_stage_b();
        let (_id, _partition, mut vps) = build_two_vps(&driver, &fake, keep_stage_a).await;
        let mut processor = vps[0].bind().unwrap();
        let mut access = processor.access_state(Vtl::Vtl0);
        let mut registers = access.registers().unwrap();
        registers.rip = SAVED_RIP;
        access.set_registers(&registers).unwrap();
        let encoded = SavedStateBlob::new(access.save_all().unwrap());
        states.push(encoded.parse::<VpSavedState>().unwrap());
    }
    assert_eq!(states[0].tsc_deadline(), None);
    assert_eq!(
        states[1].tsc_deadline(),
        Some(&vp::TscDeadline { value: 0 })
    );

    for (saved, state) in ["stage A", "stage B"].into_iter().zip(&states) {
        for (stage, keep_stage_a) in [("stage A", true), ("stage B", false)] {
            let fake = fake_hv_with_stage_b();
            let (id, _partition, mut vps) = build_two_vps(&driver, &fake, keep_stage_a).await;
            let mut processor = vps[0].bind().unwrap();
            let before = fake.register(id, 0, RegisterName::RIP.0);
            assert_ne!(before, SAVED_RIP.into());
            let result = processor.access_state(Vtl::Vtl0).restore_all(state);
            let rip = fake.register(id, 0, RegisterName::RIP.0);
            if saved == stage {
                result.unwrap();
                assert_eq!(rip, SAVED_RIP.into(), "{saved}'s state in {stage}");
            } else {
                let error = result.unwrap_err();
                let error = std::error::Error::source(&error).unwrap().to_string();
                assert!(
                    error.contains(&format!("saved in {saved}")),
                    "{saved}'s state in {stage}: {error}"
                );
                assert_eq!(rip, before, "{saved}'s state in {stage}");
            }
        }
    }
}

// Test: In stage B, save VP 1's state in the encoding that a snapshot has, while an INIT and a
//       SIPI, only one of them, or neither waits for it. Restore each state on an hv that has their
//       register, and on an older one.
// Expected: The state has what waited, and so does hv after the restore. The older hv takes only
//       the state in which neither waited: the other restores fail before they set anything, so
//       `rip` stays as it was.
#[async_test]
async fn saves_and_restores_an_init_and_a_sipi_that_wait(driver: DefaultDriver) {
    const SAVED_RIP: u64 = 0x1234;
    let register = RegisterName::LATCHED_INIT_SIPI;
    for (init, sipi, value) in [
        (false, None, 0),
        (true, None, 1),
        (false, Some(0), 2),
        (true, Some(0x9a), 0x9a03),
    ] {
        let fake = fake_hv_with_stage_b();
        let (_id, _partition, mut vps) = build_two_vps(&driver, &fake, false).await;
        let mut processor = vps[1].bind().unwrap();
        let mut access = processor.access_state(Vtl::Vtl0);
        let mut registers = access.registers().unwrap();
        registers.rip = SAVED_RIP;
        access.set_registers(&registers).unwrap();
        access.vp.set_registers(&[register], &[value]).unwrap();
        let encoded = SavedStateBlob::new(access.save_all().unwrap());
        let state = encoded.parse::<VpSavedState>().unwrap();
        let latched = vp::LatchedInitSipi { init, sipi };
        assert_eq!(state.activity().unwrap().latched, latched);

        let hvs: [fn() -> FakeHv; 2] = [fake_hv_with_stage_b, || fake_hv_with(Features::APIC)];
        for (new_hv, hv) in [true, false].into_iter().zip(hvs) {
            let fake = hv();
            let (id, _partition, mut vps) = build_two_vps(&driver, &fake, false).await;
            let mut processor = vps[1].bind().unwrap();
            let before = fake.register(id, 1, RegisterName::RIP.0);
            assert_ne!(before, SAVED_RIP.into());
            let result = processor.access_state(Vtl::Vtl0).restore_all(&state);
            let rip = fake.register(id, 1, RegisterName::RIP.0);
            if new_hv || value == 0 {
                result.unwrap();
                assert_eq!(rip, SAVED_RIP.into(), "{latched:?}, new_hv {new_hv}");
                assert_eq!(fake.register(id, 1, register.0), value);
            } else {
                let error = result.unwrap_err();
                let error = std::error::Error::source(&error).unwrap().to_string();
                assert!(error.contains("too old to take it"), "{error}");
                assert_eq!(rip, before, "{latched:?}");
            }
        }
    }
}

// Test: In stage B, save VP 1's state on an older hv, and restore it on one that has the register
//       for an INIT and a SIPI that wait.
// Expected: The state says that none waits, since the older hv doesn't tell, and it restores.
#[async_test]
async fn restores_an_older_hvs_state(driver: DefaultDriver) {
    let fake = fake_hv_with(Features::APIC);
    let (_id, _partition, mut vps) = build_two_vps(&driver, &fake, false).await;
    let mut processor = vps[1].bind().unwrap();
    let state = processor.access_state(Vtl::Vtl0).save_all().unwrap();
    let latched = state.activity().unwrap().latched;
    assert_eq!(latched, vp::LatchedInitSipi::default());

    let fake = fake_hv_with_stage_b();
    let (_id, _partition, mut vps) = build_two_vps(&driver, &fake, false).await;
    let mut processor = vps[1].bind().unwrap();
    let mut access = processor.access_state(Vtl::Vtl0);
    access.restore_all(&state).unwrap();
}

// Test: In a stage B partition, set VP 1's TSC deadline, and read it back.
// Expected: hv keeps it, as its APIC's.
#[async_test]
async fn sets_and_gets_hvs_tsc_deadline(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, _partition, mut vps) = build_two_vps(&driver, &fake, false).await;
    let mut processor = vps[1].bind().unwrap();
    let mut access = processor.access_state(Vtl::Vtl0);
    let deadline = vp::TscDeadline { value: 0x1234 };

    access.set_tsc_deadline(&deadline).unwrap();
    assert_eq!(access.tsc_deadline().unwrap(), deadline);
    assert_eq!(fake.register(id, 1, RegisterName::TSC_DEADLINE.0), 0x1234);
}
