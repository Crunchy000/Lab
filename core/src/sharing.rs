//! Verified rules for whose memory a process may start from (the boot
//! check of `template=`, `clone_of=`, `shared=1`, `tenants=`, `builder=`
//! and `runner=`, `guest/core.rs`: `sharing_check`).
//!
//! A clone starts from a copy of its template's memory, and a layer is a
//! clone that sets itself up further and is a template in turn. The core
//! describes each process as it will run it (`Proc`: the same state its
//! clone slots, roles and tenants are read from afterwards), and `check`
//! admits the description only if every rule holds (`ok`):
//!
//! * a clone's template is a template, not the clone itself, and has the
//!   clone's ABI;
//! * a clone is its template's tenant, unless the template is shared
//!   (`shared=1`) and the clone is a layer (a template itself);
//! * a shared template reads no tenant's secrets and takes no tenant's
//!   connections (it does not listen); a clone listens only if it is a
//!   layer;
//! * the registry's runtime (`tenants=`, one a machine) is a shared
//!   capability template that is no clone; its builders and runners are
//!   capability clones of it, neither templates (so its own tenant) nor
//!   listeners. Each registry tenant's layer is a clone of it, a layer
//!   (`registry_layer_ok`).
//!
//! Proven (`chain`): in an admitted description, the memory any process
//! starts from, followed up its chain of templates any number of steps, is
//! its own tenant's until the chain passes through a shared template: a
//! process holds another tenant's memory only below a runtime that reads
//! no secrets and takes no connections.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// No template.
pub const NO: usize = usize::MAX;
pub const ROLE_NONE: u8 = 0;

#[derive(Clone, Copy)]
pub struct Proc {
    /// `template=`: freezes, and clones start from it.
    pub template: bool,
    /// `shared=1`.
    pub shared: bool,
    /// The template it starts from (`NO`: none).
    pub clone_of: usize,
    pub tenant: u8,
    /// `abi=cap`.
    pub cap: bool,
    /// It has listeners of its own (`listen=`).
    pub listens: bool,
    /// It names a tenant's secrets on its command line.
    pub secrets: bool,
    /// A registry builder or runner (`ROLE_NONE`: neither).
    pub role: u8,
    /// `tenants=`: the registry's runtime.
    pub tenants_file: bool,
}

pub open spec fn proc_ok(ps: Seq<Proc>, k: int) -> bool {
    let p = ps[k];
    &&& p.shared ==> p.template && !p.secrets && !p.listens
    &&& p.tenants_file ==> p.shared && p.clone_of == NO && p.cap
    &&& p.clone_of != NO ==> {
        let t = ps[p.clone_of as int];
        &&& p.clone_of < ps.len() && p.clone_of != k
        &&& t.template && t.cap == p.cap
        &&& p.tenant != t.tenant ==> t.shared && p.template
        &&& p.listens ==> p.template
    }
    &&& p.role != ROLE_NONE ==> {
        &&& p.clone_of != NO && p.clone_of < ps.len()
        &&& ps[p.clone_of as int].tenants_file
        &&& p.cap && !p.template && !p.listens
    }
}

pub open spec fn ok(ps: Seq<Proc>) -> bool {
    &&& forall|k: int| 0 <= k < ps.len() ==> #[trigger] proc_ok(ps, k)
    &&& forall|a: int, b: int| 0 <= a < ps.len() && 0 <= b < ps.len() && #[trigger] ps[a].tenants_file && #[trigger] ps[b].tenants_file ==> a == b
}

/// The process `i` steps up `k`'s chain of templates (it stops at the top).
pub open spec fn up(ps: Seq<Proc>, k: int, i: nat) -> int
    decreases i,
{
    if i == 0 {
        k
    } else {
        let c = up(ps, k, (i - 1) as nat);
        if 0 <= c < ps.len() && ps[c].clone_of != NO {
            ps[c].clone_of as int
        } else {
            c
        }
    }
}

/// A registry tenant's layer (`tenant`, on runtime `b`) is admitted as a
/// clone of it.
pub open spec fn registry_layer_ok(ps: Seq<Proc>, b: int, tenant: u8) -> bool {
    let layer = Proc { template: true, shared: false, clone_of: b as usize, tenant, cap: true, listens: true, secrets: false, role: ROLE_NONE, tenants_file: false };
    proc_ok(ps.push(layer), ps.len() as int)
}

/// Why a description was refused.
pub enum Why {
    /// `shared=1` on one that is no template, reads secrets or listens.
    Shared,
    /// `tenants=` on one that is not a shared capability template, or is a clone.
    Tenants,
    /// Two runtimes with `tenants=`.
    TwoRegistries,
    /// `clone_of=` names no template, itself, or one of another ABI.
    Template,
    /// A clone of another tenant's template that is not shared, or is not a layer.
    Tenant,
    /// A clone that listens and is no layer.
    Listens,
    /// A builder or runner that is not a capability clone of the
    /// registry's runtime, neither template nor listener (its tenant is
    /// the runtime's: `Tenant`).
    Role,
}

fn check_one(ps: &[Proc], k: usize) -> (r: Result<(), Why>)
    requires
        k < ps@.len(),
    ensures
        r is Ok <==> proc_ok(ps@, k as int),
{
    let p = ps[k];
    if p.shared && !(p.template && !p.secrets && !p.listens) {
        return Err(Why::Shared);
    }
    if p.tenants_file && !(p.shared && p.clone_of == NO && p.cap) {
        return Err(Why::Tenants);
    }
    if p.clone_of != NO {
        if p.clone_of >= ps.len() || p.clone_of == k {
            return Err(Why::Template);
        }
        let t = ps[p.clone_of];
        if !t.template || t.cap != p.cap {
            return Err(Why::Template);
        }
        if p.tenant != t.tenant && !(t.shared && p.template) {
            return Err(Why::Tenant);
        }
        if p.listens && !p.template {
            return Err(Why::Listens);
        }
    }
    if p.role != ROLE_NONE {
        if p.clone_of == NO || p.clone_of >= ps.len() {
            return Err(Why::Role);
        }
        let t = ps[p.clone_of];
        if !t.tenants_file || !p.cap || p.template || p.listens {
            return Err(Why::Role);
        }
    }
    Ok(())
}

/// Admit `ps` if every rule holds: the first process that breaks one, and
/// which, if not.
pub fn check(ps: &[Proc]) -> (r: Result<(), (usize, Why)>)
    ensures
        r is Ok <==> ok(ps@),
{
    let n = ps.len();
    let mut k: usize = 0;
    let mut reg: usize = NO;
    while k < n
        invariant
            n == ps@.len(),
            k <= n,
            forall|j: int| 0 <= j < k ==> #[trigger] proc_ok(ps@, j),
            reg == NO ==> forall|j: int| 0 <= j < k ==> !(#[trigger] ps@[j]).tenants_file,
            reg != NO ==> reg < k && ps@[reg as int].tenants_file
                && forall|j: int| 0 <= j < k && #[trigger] ps@[j].tenants_file ==> j == reg,
        decreases n - k,
    {
        match check_one(ps, k) {
            Ok(()) => {},
            Err(w) => {
                assert(!proc_ok(ps@, k as int));
                return Err((k, w));
            },
        }
        if ps[k].tenants_file {
            if reg != NO {
                assert(ps@[reg as int].tenants_file && ps@[k as int].tenants_file && reg != k);
                return Err((k, Why::TwoRegistries));
            }
            reg = k;
        }
        k += 1;
    }
    Ok(())
}

/// Each step up an admitted chain keeps the tenant, or comes from a shared
/// template: `j` steps up, for some `1 <= j <= i`, is shared, whenever `i`
/// steps up is another tenant's.
pub proof fn chain(ps: Seq<Proc>, k: int, i: nat)
    requires
        ok(ps),
        0 <= k < ps.len(),
    ensures
        0 <= up(ps, k, i) < ps.len(),
        ps[up(ps, k, i)].tenant != ps[k].tenant ==> exists|j: nat| 1 <= j <= i && #[trigger] ps[up(ps, k, j)].shared,
        forall|j: nat| j <= i && #[trigger] ps[up(ps, k, j)].shared ==> !ps[up(ps, k, j)].secrets && !ps[up(ps, k, j)].listens,
    decreases i,
{
    assert(proc_ok(ps, k));
    assert(up(ps, k, 0) == k);
    if i > 0 {
        let i1 = (i - 1) as nat;
        chain(ps, k, i1);
        let c = up(ps, k, i1);
        assert(proc_ok(ps, c));
        if ps[c].clone_of != NO {
            let t = ps[c].clone_of as int;
            assert(up(ps, k, i) == t);
            if ps[t].tenant != ps[k].tenant {
                if ps[c].tenant == ps[k].tenant {
                    // This step changed the tenant: its template is shared.
                    assert(ps[t].shared);
                    assert(ps[up(ps, k, i)].shared);
                } else {
                    let j = choose|j: nat| 1 <= j <= i1 && #[trigger] ps[up(ps, k, j)].shared;
                    assert(1 <= j <= i && ps[up(ps, k, j)].shared);
                }
            }
        } else {
            assert(up(ps, k, i) == c);
            if ps[c].tenant != ps[k].tenant {
                let j = choose|j: nat| 1 <= j <= i1 && #[trigger] ps[up(ps, k, j)].shared;
                assert(1 <= j <= i && ps[up(ps, k, j)].shared);
            }
        }
        assert forall|j: nat| j <= i && #[trigger] ps[up(ps, k, j)].shared implies
            !ps[up(ps, k, j)].secrets && !ps[up(ps, k, j)].listens by {
            if j < i {
            } else {
                assert(proc_ok(ps, up(ps, k, i)));
            }
        }
    }
}

/// A registry tenant's layer, whatever its tenant, is admitted on the
/// registry's runtime.
pub proof fn registry_layers(ps: Seq<Proc>, b: int, tenant: u8)
    requires
        ok(ps),
        0 <= b < ps.len(),
        ps.len() < NO,
        ps[b].tenants_file,
    ensures
        registry_layer_ok(ps, b, tenant),
{
    assert(proc_ok(ps, b));
    let layer = Proc { template: true, shared: false, clone_of: b as usize, tenant, cap: true, listens: true, secrets: false, role: ROLE_NONE, tenants_file: false };
    let qs = ps.push(layer);
    assert(qs[ps.len() as int] == layer);
    assert(qs[b] == ps[b]);
}

} // verus!
