//! `envelope.rs`: who may load a new program into which process, and who
//! may read whose log, after boot.
//!
//! Proven (ASSURANCE.md): `may_load` is true exactly when the caller is its
//! tenant's control task and the target is a workload of the same tenant,
//! not the caller, with a staged-image slot no other process uses;
//! `may_read_log` exactly when the caller is its tenant's control task and
//! the target is a process of the same tenant; nothing changes the table
//! after boot.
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
    Netd,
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
        R::Netd => Role::Netd,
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

/// Tenant 1: a control task, two workloads and a netd. Tenant 2: a control
/// task and a workload.
fn two_tenants() -> Vec<P> {
    vec![
        P { tenant: 1, role: R::Control, slot: Some(0) },
        P { tenant: 1, role: R::Workload, slot: Some(1) },
        P { tenant: 1, role: R::Workload, slot: Some(2) },
        P { tenant: 1, role: R::Netd, slot: Some(3) },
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
    assert!(!e.may_load_exec(3, 1), "nor does a netd");
    assert!(!e.may_load_exec(0, 3), "a netd is never replaced");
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
    // A workload or a netd reads nobody's log, not even its own.
    for c in [1usize, 2, 3, 5] {
        for t in 0..6 {
            assert!(!e.may_read_log_exec(c, t), "process {c} reading process {t}'s log");
        }
    }
    assert!(!e.may_read_log_exec(0, 6) && !e.may_read_log_exec(6, 0) && !e.may_read_log_exec(usize::MAX, 0));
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
            Role::Netd => R::Netd,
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
                role: r.pick(&[R::Workload, R::Workload, R::Control, R::Netd]),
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
        }
    });
}
