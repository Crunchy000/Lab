//! Who may load a program into whom and read whose logs (`envelope.rs`),
//! against the rule as `ASSURANCE.md` states it: a control process may load
//! only into a workload of its own tenant that holds a slot no other process
//! holds, and may read the logs of its own tenant's processes only; nobody
//! else may do either. Tables of any shape, mismatched lengths included.
#![no_main]

use core_fuzz::envelope::{Envelopes, Role};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fn is(r: Role, w: u8) -> bool {
    matches!((r, w), (Role::Workload, 0) | (Role::Control, 1) | (Role::Netd, 2))
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let n = i.below(12);
    let tenants = 1 + i.below(4) as u8;
    let mut tenant: Vec<u8> = (0..n).map(|_| i.u8() % tenants).collect();
    let mut role: Vec<u8> = (0..n).map(|_| i.u8() % 3).collect();
    let mut slot: Vec<Option<u8>> = (0..n).map(|_| if i.below(4) == 0 { None } else { Some(i.u8() % 6) }).collect();
    // Sometimes lists of different lengths: `new` must refuse them.
    match i.below(16) {
        0 => tenant.push(0),
        1 => role.push(0),
        2 => {
            slot.pop();
        }
        _ => {}
    }
    let roles: Vec<Role> = role.iter().map(|&r| [Role::Workload, Role::Control, Role::Netd][r as usize]).collect();
    let e = Envelopes::new(tenant.clone(), roles, slot.clone());
    if tenant.len() != role.len() || slot.len() != tenant.len() {
        assert!(e.is_none());
        return;
    }
    let e = e.unwrap();
    assert_eq!(e.len_exec(), n);
    for p in 0..n + 2 {
        assert_eq!(e.tenant(p), tenant.get(p).copied());
        assert_eq!(e.role(p).map(|r| is(r, role[p])), (p < n).then_some(true));
    }
    for c in 0..n + 2 {
        for t in 0..n + 2 {
            let both = c < n && t < n;
            let ctl = both && role[c] == 1;
            let same = both && tenant[c] == tenant[t];
            assert_eq!(e.may_read_log_exec(c, t), ctl && same, "log {c} {t}");
            let only = both && slot[t].is_some() && (0..n).all(|j| j == t || slot[j] != slot[t]);
            assert_eq!(e.may_load_exec(c, t), ctl && same && c != t && role[t] == 0 && only, "load {c} {t}");
        }
    }
    let _ = (e.may_load_exec(usize::MAX, 0), e.may_read_log_exec(0, usize::MAX));
});
