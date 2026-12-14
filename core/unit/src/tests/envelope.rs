//! `envelope.rs`: who may load a new program into which process, and who
//! may read whose log, after boot.
//!
//! Proven (ASSURANCE.md): `may_load` is true exactly when the caller is its
//! tenant's control task and the target is a workload of the same tenant,
//! not the caller, with a staged-image slot no other process uses;
//! `may_read_log` exactly when the caller is its tenant's control task and
//! the target is a process of the same tenant; `may_read_tenant_log`
//! (a registry tenant's log) exactly when the caller is a control task of
//! that tenant's number or relaying its signed request, or the machine's
//! log shipper; nothing changes the table after boot.
//!
//! Added here: both gates against the rule written out here in plain Rust,
//! for every pair of processes of many tables, and the consequences a
//! tenant relies on, read off the answers alone.

use crate::envelope::*;
use crate::support::{cases, Rng};

#[derive(Clone, Copy, PartialEq, Debug)]
enum R {
    Workload,
    Control,
    Shipper,
    Loader,
}

/// One process as the operator configured it.
#[derive(Clone, Copy, Debug)]
struct P {
    tenant: u8,
    role: R,
    slot: Option<u8>,
}

fn table(ps: &[P]) -> Envelopes {
    let role = |r: R| match r {
        R::Workload => Role::Workload,
        R::Control => Role::Control,
        R::Shipper => Role::Shipper,
        R::Loader => Role::Loader,
    };
    Envelopes::new(ps.iter().map(|p| p.tenant).collect(), ps.iter().map(|p| role(p.role)).collect(), ps.iter().map(|p| p.slot).collect())
        .expect("three lists of one length")
}

/// The rule for LOAD, as README.md states it.
fn may_load(ps: &[P], c: usize, t: usize) -> bool {
    let (Some(caller), Some(target)) = (ps.get(c), ps.get(t)) else { return false };
    c != t
        && caller.role == R::Control
        && target.role == R::Workload
        && caller.tenant == target.tenant
        && target.slot.is_some()
        && ps.iter().enumerate().all(|(j, p)| j == t || p.slot != target.slot)
}

/// The rule for LOGS.
fn may_read_log(ps: &[P], c: usize, t: usize) -> bool {
    let (Some(caller), Some(target)) = (ps.get(c), ps.get(t)) else { return false };
    caller.role == R::Control && caller.tenant == target.tenant
}

/// The rule for TLOGS and TSHIP: registry tenant `owner`'s log, with or
/// without the tenant's signature.
fn may_read_tenant_log(ps: &[P], c: usize, owner: u8, signed: bool) -> bool {
    let Some(caller) = ps.get(c) else { return false };
    match caller.role {
        R::Control => caller.tenant == owner || signed,
        R::Shipper => true,
        R::Workload | R::Loader => false,
    }
}

/// Tenant 1: a control task, two workloads and a workload with no slot of
/// its own. Tenant 2: a control task and a workload.
fn two_tenants() -> Vec<P> {
    vec![
        P { tenant: 1, role: R::Control, slot: Some(0) },
        P { tenant: 1, role: R::Workload, slot: Some(1) },
        P { tenant: 1, role: R::Workload, slot: Some(2) },
        P { tenant: 1, role: R::Workload, slot: None },
        P { tenant: 2, role: R::Control, slot: Some(4) },
        P { tenant: 2, role: R::Workload, slot: Some(5) },
    ]
}

#[test]
fn a_control_task_loads_into_its_own_tenants_workloads() {
    let e = table(&two_tenants());
    assert!(e.may_load_exec(0, 1) && e.may_load_exec(0, 2));
    assert!(e.may_load_exec(4, 5));
}

#[test]
fn nobody_loads_into_another_tenant() {
    let e = table(&two_tenants());
    assert!(!e.may_load_exec(0, 5), "tenant 1's control task, tenant 2's workload");
    assert!(!e.may_load_exec(4, 1) && !e.may_load_exec(4, 2));
    assert!(!e.may_load_exec(0, 4) && !e.may_load_exec(4, 0), "nor into its control task");
}

#[test]
fn only_a_control_task_loads_and_only_into_a_workload() {
    let e = table(&two_tenants());
    assert!(!e.may_load_exec(1, 2), "a workload loads into nothing");
    assert!(!e.may_load_exec(3, 1), "nor does a workload with no slot");
    assert!(!e.may_load_exec(0, 3), "a process with no slot of its own is never replaced");
    assert!(!e.may_load_exec(0, 0), "a control task does not replace itself");
    for outside in [6usize, 7, usize::MAX] {
        assert!(!e.may_load_exec(0, outside) && !e.may_load_exec(outside, 1), "process {outside} does not exist");
    }
}

/// LOAD rewrites the target's staged image. If another process ran from
/// the same slot, loading into one would change the other's program too.
#[test]
fn a_load_needs_a_slot_that_is_the_targets_alone() {
    let mut ps = two_tenants();
    ps[1].slot = None;
    assert!(!table(&ps).may_load_exec(0, 1), "a target with no slot of its own");
    assert!(table(&ps).may_load_exec(0, 2), "the other workload is not affected");

    let mut ps = two_tenants();
    ps[2].slot = ps[1].slot;
    assert!(!table(&ps).may_load_exec(0, 1) && !table(&ps).may_load_exec(0, 2), "two workloads of one tenant on one slot");

    let mut ps = two_tenants();
    ps[5].slot = ps[1].slot;
    assert!(!table(&ps).may_load_exec(0, 1), "a slot shared with another tenant's process");
    assert!(!table(&ps).may_load_exec(4, 5));
}

#[test]
fn a_control_task_reads_its_own_tenants_logs_and_no_others() {
    let e = table(&two_tenants());
    for t in 0..4 {
        assert!(e.may_read_log_exec(0, t), "tenant 1's process {t}, its own included");
    }
    assert!(!e.may_read_log_exec(0, 4) && !e.may_read_log_exec(0, 5), "tenant 2's logs");
    assert!(e.may_read_log_exec(4, 4) && e.may_read_log_exec(4, 5));
    assert!(!e.may_read_log_exec(4, 0) && !e.may_read_log_exec(4, 3));
    // A workload reads nobody's log, not even its own.
    for c in [1usize, 2, 3, 5] {
        for t in 0..6 {
            assert!(!e.may_read_log_exec(c, t), "process {c} reading process {t}'s log");
        }
    }
    assert!(!e.may_read_log_exec(0, 6) && !e.may_read_log_exec(6, 0) && !e.may_read_log_exec(usize::MAX, 0));
}

/// Registry tenants 40 and 41 have no process. Tenant 1's control task
/// reads their logs only with their signature; the shipper (tenant 8)
/// reads them all and nothing else.
#[test]
fn a_registry_tenants_log_needs_its_signature_or_the_shipper() {
    let mut ps = two_tenants();
    ps.push(P { tenant: 8, role: R::Shipper, slot: None });
    let e = table(&ps);
    for owner in [40u8, 41] {
        assert!(!e.may_read_tenant_log_exec(0, owner, false), "tenant 1's control task, unsigned");
        assert!(e.may_read_tenant_log_exec(0, owner, true), "relaying the tenant's signed request");
        assert!(e.may_read_tenant_log_exec(6, owner, false), "the shipper");
        for c in [1usize, 2, 3, 5] {
            assert!(!e.may_read_tenant_log_exec(c, owner, true), "a workload, even signed");
        }
    }
    assert!(e.may_read_tenant_log_exec(0, 1, false), "a control task of the tenant's own number");
    assert!(!e.may_read_tenant_log_exec(7, 40, true) && !e.may_read_tenant_log_exec(usize::MAX, 40, true), "no such process");
    // The shipper reads no process's log and loads nothing.
    for t in 0..8 {
        assert!(!e.may_read_log_exec(6, t) && !e.may_load_exec(6, t), "the shipper and process {t}");
    }
}

/// The code loader (tenant 8) installs tenants' code and does nothing
/// else; nobody else installs code.
#[test]
fn only_the_code_loader_installs_code_and_it_does_nothing_else() {
    let mut ps = two_tenants();
    ps.push(P { tenant: 8, role: R::Loader, slot: None });
    ps.push(P { tenant: 8, role: R::Shipper, slot: None });
    let e = table(&ps);
    let l = ps.len() - 2;
    assert!(e.may_install_code_exec(l));
    for c in (0..ps.len()).filter(|&c| c != l) {
        assert!(!e.may_install_code_exec(c), "process {c} ({:?})", ps[c].role);
    }
    assert!(!e.may_install_code_exec(ps.len()) && !e.may_install_code_exec(usize::MAX));
    for t in 0..ps.len() + 1 {
        assert!(!e.may_read_log_exec(l, t) && !e.may_load_exec(l, t), "the loader and process {t}");
    }
    for owner in [1u8, 8, 40] {
        for signed in [false, true] {
            assert!(!e.may_read_tenant_log_exec(l, owner, signed), "the loader reading tenant {owner}'s log");
        }
    }
}

#[test]
fn the_table_is_what_boot_gave_it() {
    let ps = two_tenants();
    let e = table(&ps);
    assert_eq!(e.len_exec(), ps.len());
    for (k, p) in ps.iter().enumerate() {
        assert_eq!(e.tenant(k), Some(p.tenant));
        let role = match e.role(k).expect("a process") {
            Role::Workload => R::Workload,
            Role::Control => R::Control,
            Role::Shipper => R::Shipper,
            Role::Loader => R::Loader,
        };
        assert_eq!(role, p.role);
    }
    assert!(e.tenant(ps.len()).is_none() && e.role(ps.len()).is_none() && e.tenant(usize::MAX).is_none());
}

#[test]
fn lists_of_different_lengths_make_no_table() {
    assert!(Envelopes::new(vec![1, 1], vec![Role::Control], vec![None, None]).is_none());
    assert!(Envelopes::new(vec![1, 1], vec![Role::Control, Role::Workload], vec![None]).is_none());
    assert!(Envelopes::new(vec![1], vec![Role::Control, Role::Workload], vec![None, None]).is_none());
    let empty = Envelopes::new(vec![], vec![], vec![]).expect("no processes is a table");
    assert!(!empty.may_load_exec(0, 0) && !empty.may_read_log_exec(0, 0));
}

/// Many tables, with few enough tenants and slots that everything
/// collides, and every pair of processes (and some that do not exist):
/// both gates give exactly the rule's answer.
#[test]
fn both_gates_are_exactly_the_rule() {
    cases(3000, |r: &mut Rng| {
        let n = r.below(9) as usize;
        let ps: Vec<P> = (0..n)
            .map(|_| P {
                tenant: r.below(3) as u8,
                role: r.pick(&[R::Workload, R::Workload, R::Control, R::Shipper, R::Loader]),
                slot: if r.chance(1, 5) { None } else { Some(r.below(6) as u8) },
            })
            .collect();
        let e = table(&ps);
        for c in 0..n + 2 {
            for t in 0..n + 2 {
                assert_eq!(e.may_load_exec(c, t), may_load(&ps, c, t), "load {c} -> {t} in {ps:?}");
                assert_eq!(e.may_read_log_exec(c, t), may_read_log(&ps, c, t), "log {c} <- {t} in {ps:?}");
                // What a tenant relies on, from the gate's answers alone.
                if e.may_load_exec(c, t) {
                    assert_eq!(ps[c].tenant, ps[t].tenant, "a load left its tenant");
                    assert!(ps[t].role == R::Workload && c != t);
                    assert!(ps.iter().enumerate().all(|(j, p)| j == t || p.slot != ps[t].slot), "the slot rewritten is another process's too");
                }
                if e.may_read_log_exec(c, t) {
                    assert_eq!(ps[c].tenant, ps[t].tenant, "a log left its tenant");
                    assert_eq!(ps[c].role, R::Control);
                }
            }
            // Only the code loader installs code.
            assert_eq!(e.may_install_code_exec(c), ps.get(c).is_some_and(|p| p.role == R::Loader), "code by {c} in {ps:?}");
            for owner in 0..4u8 {
                for signed in [false, true] {
                    let got = e.may_read_tenant_log_exec(c, owner, signed);
                    assert_eq!(got, may_read_tenant_log(&ps, c, owner, signed), "tenant log {c} <- {owner} ({signed}) in {ps:?}");
                    if got && !signed {
                        assert!(ps[c].role == R::Shipper || ps[c].tenant == owner, "an unsigned read of another tenant's log");
                    }
                }
            }
        }
    });
}
